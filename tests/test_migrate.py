"""Offline regression checks for the Vault KV v2 migrator."""
import base64
import json
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

import migrate as migrator
from migrate import (AuthBinding, Location, MigrationError, Snapshot, Vault, VaultError, address, canonical,
                     effective_namespace, gitops_managed, guarded_source_patch, validate_inventory,
                     verify_auth, verify_bindings, verify_clusters, verify_secret_owner,
                     verify_source_baseline)


def envelope(data, version):
    rendered = {key: base64.b64encode(value.encode()).decode()
                for key, value in data.items() if isinstance(value, str)}
    rendered["_raw"] = base64.b64encode(canonical(
        {"data": data, "metadata": {"version": version}}
    ).encode()).decode()
    return {"data": rendered}


def binding(uid="a", namespace=""):
    return AuthBinding(("apps", "old"), namespace, uid, {},
                       ("operator", "vault"), "conn", {}, None)


class MigrationSafetyTests(unittest.TestCase):
    def test_normalizes_aliases_and_rejects_same_vault_cluster(self):
        self.assertEqual(address("https://vault.example:443/"), address("https://VAULT.example"))
        source, target = Mock(), Mock()
        source.cluster_id.return_value = target.cluster_id.return_value = "same-cluster"
        with self.assertRaisesRegex(MigrationError, "same cluster ID"):
            verify_clusters(source, target)
        target.cluster_id.return_value = "changed"
        with self.assertRaisesRegex(MigrationError, "identity changed"):
            verify_clusters(source, target, ("same-cluster", "original-target"))

    def test_kv1_rejected_before_write(self):
        vault = object.__new__(Vault)
        vault.label = "Target"
        vault.call = Mock(return_value={"type": "kv", "path": "secret/", "options": {"version": "1"}})
        with self.assertRaisesRegex(MigrationError, "exact KV v2 mount"):
            vault.create(Location("secret", "apps/dev"), {"key": "dummy"})
        vault.call.assert_called_once_with("KV mount preflight", "sys/internal/ui/mounts/secret/data/apps/dev")

    def test_kv2_writes_with_create_only_cas_and_preserves_wire_numbers(self):
        vault = object.__new__(Vault)
        vault.label = "Target"
        vault.call = Mock(side_effect=[
            {"type": "kv", "path": "secret/", "options": {"version": "2"}},
            {"version": 1},
        ])
        payload = {"decimal": Decimal("0.123456789012345678901234567890123456789")}
        vault.create(Location("secret", "apps/dev"), payload)
        self.assertEqual(vault.call.call_args.args[2], {"options": {"cas": 0}, "data": payload})
        self.assertEqual(canonical(payload), '{"decimal":0.123456789012345678901234567890123456789}')

    def test_cas_conflict_does_not_retry_with_an_overwrite(self):
        vault = object.__new__(Vault)
        vault.label = "Target"
        vault.call = Mock(side_effect=[
            {"type": "kv", "path": "secret/", "options": {"version": "2"}},
            VaultError("KV create with CAS=0", 400),
        ])
        with self.assertRaises(VaultError):
            vault.create(Location("secret", "apps/dev"), {"message": "dummy"})
        self.assertEqual(vault.call.call_count, 2)
        self.assertEqual(vault.call.call_args.args[2]["options"], {"cas": 0})

    def test_namespace_inheritance(self):
        self.assertEqual(effective_namespace({}, binding(namespace="tenant")), "tenant")
        self.assertEqual(effective_namespace({"namespace": "other/"}, binding(namespace="tenant")), "other")

    def test_target_auth_must_allow_consumer_namespace(self):
        oc = Mock()
        oc.get.return_value = {"metadata": {"uid": "auth"}, "spec": {"allowedNamespaces": ["elsewhere"]}}
        with self.assertRaisesRegex(MigrationError, "does not explicitly allow"):
            verify_auth(oc, "apps", "operator/shared", Mock(), target=True)

    def test_auth_or_connection_drift_is_detected(self):
        entry = SimpleNamespace(ref=("apps", "example"), before={"vaultAuthRef": "old"},
                                after={"vaultAuthRef": "new"}, source_auth=binding(),
                                target_auth=binding(), name="apps/example")
        with patch("migrate.verify_auth", side_effect=[binding(), binding(uid="changed")]):
            with self.assertRaisesRegex(MigrationError, "changed"):
                verify_bindings(None, None, None, entry)

    def test_stale_destination_is_rejected(self):
        with self.assertRaisesRegex(MigrationError, "behind or differs"):
            verify_source_baseline(envelope({"message": "stale"}, 2),
                                   Snapshot({"message": "current"}, 3), {})
        with self.assertRaisesRegex(MigrationError, "behind or differs"):
            verify_source_baseline(envelope({"message": "same"}, 2),
                                   Snapshot({"message": "same"}, 3), {})
        secret = envelope({"message": "same"}, 3)
        verify_source_baseline(secret, Snapshot({"message": "same"}, 3), {})
        secret["data"]["message"] = "ZHJpZnQ="
        with self.assertRaisesRegex(MigrationError, "values differ"):
            verify_source_baseline(secret, Snapshot({"message": "same"}, 3), {})

    def test_string_only_baseline_when_raw_is_excluded(self):
        verify_source_baseline({"data": {"message": "ZHVtbXk="}},
                               Snapshot({"message": "dummy"}, 3), {"excludeRaw": True})
        with self.assertRaisesRegex(MigrationError, "Cannot verify"):
            verify_source_baseline({"data": {}}, Snapshot({"count": 3}, 1), {"excludeRaw": True})

    def test_immutable_or_unowned_destination_rejected(self):
        owner = {"uid": "source", "name": "sync", "kind": "VaultStaticSecret",
                 "apiVersion": "secrets.hashicorp.com/v1beta1"}
        valid = {"metadata": {"ownerReferences": [owner]}}
        verify_secret_owner(valid, "source", "sync")
        with self.assertRaisesRegex(MigrationError, "immutable"):
            verify_secret_owner({**valid, "immutable": True}, "source", "sync")
        with self.assertRaisesRegex(MigrationError, "owned solely"):
            verify_secret_owner(valid, "different", "sync")
        with self.assertRaisesRegex(MigrationError, "owned solely"):
            verify_secret_owner({"metadata": {"ownerReferences": [owner, {**owner, "uid": "other"}]}},
                                "source", "sync")

    def test_patch_guards_source_and_destination_but_mutates_only_necessary_fields(self):
        before = {"type": "kv-v2", "path": "old", "vaultAuthRef": "old",
                  "version": 2, "mount": "secret", "destination": {"name": "same", "create": True}}
        operations = guarded_source_patch(before, {**before, "path": "new", "vaultAuthRef": "new", "version": 1},
                                         ("apps", "example"))
        self.assertEqual([op["path"] for op in operations if op["op"] != "test"],
                         ["/spec/vaultAuthRef", "/spec/path", "/spec/version"])
        self.assertIn({"op": "test", "path": "/metadata/namespace", "value": "apps"}, operations)
        self.assertIn({"op": "test", "path": "/spec/path", "value": "old"}, operations)
        self.assertIn({"op": "test", "path": "/spec/destination/name", "value": "same"}, operations)

    def test_gitops_detection_includes_label_only_argocd(self):
        self.assertTrue(gitops_managed({"labels": {"app.kubernetes.io/instance": "app-release"}}))
        self.assertTrue(gitops_managed({"managedFields": [{"manager": "kustomize-controller"}]}))
        self.assertFalse(gitops_managed({"labels": {"app": "unmanaged"}}))

    def test_inventory_rejects_filename_collision_and_unknown_fields(self):
        config = json.loads((PROJECT / "inventory.example.json").read_text())
        validate_inventory(config)
        row = config["secrets"][0]
        config["secrets"] = [
            {**row, "namespace": "a--b", "vault_static_secret": "c"},
            {**row, "namespace": "a", "vault_static_secret": "b--c",
             "target": {**row["target"], "path": "different"}},
        ]
        with self.assertRaisesRegex(MigrationError, "Duplicate output filename"):
            validate_inventory(config)
        config["source"]["insecure"] = True
        with self.assertRaisesRegex(MigrationError, "unsupported fields"):
            validate_inventory(config)


    def test_target_auth_supports_configured_service_account_methods(self):
        for method in ("jwt", "kubernetes"):
            with self.subTest(method=method):
                config = {"role": "app-reader", "serviceAccount": "app"}
                if method == "jwt":
                    config["audiences"] = ["intended-audience.example"]
                spec = {"method": method, "mount": "workload-auth", method: config,
                        "vaultConnectionRef": "target"}
                oc = Mock()
                oc.get.side_effect = [
                    {"metadata": {"uid": "auth"}, "spec": spec},
                    {"metadata": {"uid": "conn"}, "spec": {"address": "https://target.example"}},
                    {"metadata": {"uid": "sa"}},
                ]
                vault = SimpleNamespace(address="https://target.example", label="Target")
                result = verify_auth(oc, "apps", "target-auth", vault, target=True)
                self.assertEqual(result.service_account_uid, "sa")
                oc.get.assert_any_call("serviceaccount", ("apps", "app"))

    def test_jwt_requires_an_explicit_audience(self):
        oc = Mock()
        oc.get.side_effect = [
            {"metadata": {"uid": "auth"}, "spec": {
                "method": "jwt", "mount": "workload-auth", "vaultConnectionRef": "target",
                "jwt": {"role": "app", "serviceAccount": "app"},
            }},
            {"metadata": {"uid": "conn"}, "spec": {"address": "https://target.example"}},
        ]
        vault = SimpleNamespace(address="https://target.example", label="Target")
        with self.assertRaisesRegex(MigrationError, "configure its token audiences"):
            verify_auth(oc, "apps", "target-auth", vault, target=True)

    def test_invalid_cli_inventory_fails_before_network_or_output(self):
        with tempfile.TemporaryDirectory() as workdir:
            folder = Path(workdir)
            inventory = folder / "inventory.json"
            inventory.write_text('{"source": {}, "target": {}, "secrets": []}')
            logs = folder / "logs"
            result = subprocess.run(
                [sys.executable, "-B", str(PROJECT / "migrate.py"), "plan",
                 "--inventory", str(inventory), "--context", "unit-test",
                 "--kubectl", "must-not-run", "--log-dir", str(logs)],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("source is missing", result.stderr)
            logfile, = logs.glob("*.log")
            self.assertIn("ERROR Migration stopped", logfile.read_text())
            self.assertIn(str(logfile), result.stdout)

    def test_declined_copy_does_not_publish_a_batch(self):
        example = json.loads((PROJECT / "inventory.example.json").read_text())
        source, target, oc = Mock(), Mock(), Mock()
        source.address = source.endpoint = "https://source.example"
        target.address = target.endpoint = "https://target.example"
        source.cluster_id.return_value = "source-id"
        target.cluster_id.return_value = "target-id"
        oc.env = {}
        snapshot = Snapshot({"key": "dummy"}, 1)
        source.read.return_value = snapshot
        target.create.return_value = {"version": 1}

        def entry(name):
            return SimpleNamespace(
                ref=("apps", name), name=name, destination=name,
                source_path=Location("secret", f"old/{name}"),
                target_path=Location("secret", f"new/{name}"),
                before={"path": f"old/{name}", "vaultAuthRef": "old"},
                after={"path": f"new/{name}", "vaultAuthRef": "new"},
                source_auth=SimpleNamespace(auth_spec={"vaultConnectionRef": "old"}),
                target_auth=SimpleNamespace(auth_spec={"vaultConnectionRef": "new"}),
                pinned=None, source_snapshot=snapshot, target_snapshot=None, gitops=False,
            )

        example["secrets"] = [{}, {}]
        with tempfile.TemporaryDirectory() as workdir:
            out = Path(workdir) / "migration"
            args = ["migrate.py", "migrate", "--inventory", "unused.json",
                    "--context", "unit-test", "--out", str(out)]
            with (
                patch.object(sys, "argv", args),
                patch.object(migrator, "enable_file_log"),
                patch.object(migrator, "load_config", return_value=example),
                patch.object(migrator, "Vault", side_effect=[source, target]),
                patch.object(migrator, "Kubernetes", return_value=oc),
                patch.object(migrator, "read_entry", side_effect=[entry("first"), entry("second")]),
                patch.object(migrator, "current_resource"),
                patch.object(migrator, "verify_bindings"),
                patch.object(migrator, "verify_vault_copies"),
                patch.object(migrator, "confirm",
                             side_effect=[None, None, MigrationError("declined")]),
                patch.object(migrator, "write_patches") as publish,
            ):
                with self.assertRaisesRegex(MigrationError, "declined"):
                    migrator.main()
            target.create.assert_called_once()
            publish.assert_not_called()
            self.assertFalse((out / "cutover").exists())
            self.assertFalse((out / "rollback").exists())


if __name__ == "__main__":
    unittest.main()
