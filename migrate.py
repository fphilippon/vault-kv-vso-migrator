#!/usr/bin/env python3
"""Move existing VSO-managed Kubernetes Secrets between two Vault KV v2 sources."""

import argparse
import base64
import json
import logging
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from decimal import Decimal
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener


LOG = logging.getLogger("vault-kv-vso-migrator")
SOURCE_FIELDS = ("vaultAuthRef", "path", "mount", "namespace", "version")


class MigrationError(Exception):
    pass


class VaultError(MigrationError):
    def __init__(self, operation, status):
        super().__init__(f"{operation} returned HTTP {status}")
        self.status = status


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def require(condition, message):
    if not condition:
        raise MigrationError(message)


def canonical(data):
    # Vault preserves JSON numbers. Encoding Decimal as a number avoids
    # rounding already at the point where a payload is read or compared.
    if isinstance(data, Decimal):
        require(data.is_finite(), "Vault payload contains a non-finite JSON number")
        return str(data)
    if isinstance(data, dict):
        return "{" + ",".join(json.dumps(key) + ":" + canonical(data[key])
                              for key in sorted(data)) + "}"
    if isinstance(data, list):
        return "[" + ",".join(map(canonical, data)) + "]"
    return json.dumps(data, separators=(",", ":"), allow_nan=False)


def load_config(path):
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Inventory contains a duplicate JSON key")
            result[key] = value
        return result

    try:
        config = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    except (OSError, ValueError):
        raise MigrationError(f"Cannot read inventory {path}") from None
    validate_inventory(config)
    return config


def address(value):
    require(isinstance(value, str) and value == value.strip()
            and not any(ord(c) < 33 or ord(c) == 127 for c in value),
            "Vault address must be an HTTP(S) origin without whitespace")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise MigrationError("Vault address has an invalid host or port") from None
    require(
        parsed.scheme in {"http", "https"} and parsed.hostname
        and not parsed.username and not parsed.password and "@" not in parsed.netloc
        and parsed.path in {"", "/"} and not parsed.query and not parsed.fragment,
        "Vault address must be an HTTP(S) origin without credentials or a path",
    )
    hostname = parsed.hostname.lower()
    host = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None and port != {"http": 80, "https": 443}[parsed.scheme]:
        host = f"{host}:{port}"
    return f"{parsed.scheme}://{host}"


def vault_path(value):
    require(isinstance(value, str), "Vault path must be a string")
    parts = value.split("/")
    require(all(p not in {"", ".", ".."} and p == p.strip() and
                not any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in p) for p in parts),
            "Use a relative Vault path without empty, dot, backslash or control-character segments")
    return "/".join(quote(p, safe="") for p in parts)


def vault_namespace(value):
    require(isinstance(value, str), "Vault namespace must be a string")
    namespace = value.strip("/")
    if namespace:
        vault_path(namespace)
    return namespace


def object_ref(value, namespace):
    parts = value.split("/") if isinstance(value, str) and value else []
    if len(parts) == 1:
        parts.insert(0, namespace)
    require(len(parts) == 2 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", p)
                                   for p in parts),
            "Kubernetes resource references must use name or namespace/name")
    return tuple(parts)


def inventory_fields(data, required, optional, location):
    require(isinstance(data, dict), f"{location} must be a JSON object")
    missing = required - data.keys()
    require(not missing, f"{location} is missing: {', '.join(sorted(missing))}")
    require(not (data.keys() - required - optional), f"{location} has unsupported fields")


def validate_inventory(config):
    inventory_fields(config, {"source", "target", "secrets"}, set(), "Inventory")
    for side in ("source", "target"):
        entry = config[side]
        inventory_fields(entry, {"address", "token_env"},
                         {"api_address", "ca_file", "namespace", "default_auth_ref",
                          "default_connection_ref"}, side)
        address(entry["address"])
        if "api_address" in entry:
            address(entry["api_address"])
        vault_namespace(entry.get("namespace", ""))
        token_env = entry["token_env"]
        require(isinstance(token_env, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token_env),
                f"{side}.token_env must be an environment variable name")
        if "ca_file" in entry:
            require(isinstance(entry["ca_file"], str) and entry["ca_file"],
                    f"{side}.ca_file must be a file path")
        for field in ("default_auth_ref", "default_connection_ref"):
            if field in entry:
                ref = object_ref(entry[field], "")
                require(ref[1] == "default", f"{side}.{field} must name the VSO namespace's default object")
        if "default_auth_ref" in entry and "default_connection_ref" in entry:
            require(entry["default_auth_ref"].split("/")[0] == entry["default_connection_ref"].split("/")[0],
                    f"{side} VSO defaults must be in the same operator namespace")
    require(config["source"]["token_env"] != config["target"]["token_env"],
            "Configure separate environment variables for the source and target Vault tokens")
    rows = config["secrets"]
    require(isinstance(rows, list) and rows, "Inventory must contain secret mappings")
    for index, row in enumerate(rows, start=1):
        label = f"Secret mapping {index}"
        inventory_fields(row, {"namespace", "vault_static_secret", "destination_secret", "source", "target"},
                         {"allow_rollout_restart"}, label)
        for key in ("namespace", "vault_static_secret", "destination_secret"):
            require(isinstance(row[key], str) and "/" not in row[key], f"{label}.{key} must be an Kubernetes name")
            object_ref(row[key], "inventory")
        require(isinstance(row.get("allow_rollout_restart", False), bool),
                f"{label}.allow_rollout_restart must be true or false")
        inventory_fields(row["source"], {"mount", "path"}, set(), f"{label}.source")
        inventory_fields(row["target"], {"mount", "path", "vault_auth_ref"}, set(), f"{label}.target")
        for side in ("source", "target"):
            Location(row[side]["mount"], row[side]["path"])
        object_ref(row["target"]["vault_auth_ref"], row["namespace"])

    refs = [(row["namespace"], row["vault_static_secret"]) for row in rows]
    require(all(len("--".join(ref) + ".yaml") <= 255 for ref in refs),
            "An output patch filename exceeds 255 characters")
    destinations = [(row["namespace"], row["destination_secret"]) for row in rows]
    paths = [(row["target"]["mount"], row["target"]["path"]) for row in rows]
    for values, label in ((refs, "VaultStaticSecret"), (destinations, "Kubernetes destination Secret"),
                          (paths, "target Vault path"), (["--".join(ref) for ref in refs], "output filename")):
        require(len(set(values)) == len(rows), f"Duplicate {label} in inventory")


class Vault:
    def __init__(self, settings, label, base, allow_loopback):
        self.label = label
        self.address = address(settings["address"])
        self.namespace = vault_namespace(settings.get("namespace", ""))
        self.default_auth_ref = settings.get("default_auth_ref", "")
        self.default_connection_ref = settings.get("default_connection_ref", "")
        self.endpoint = address(settings.get("api_address", self.address))
        if self.endpoint != self.address or not self.endpoint.startswith("https://"):
            require(allow_loopback and urlsplit(self.endpoint).hostname in {"127.0.0.1", "::1", "localhost"},
                    "Vault API overrides and HTTP access require --allow-loopback-api and a loopback address")
        token_env = settings["token_env"]
        self.token = os.environ.get(token_env)
        require(self.token, f"Set the environment variable {token_env} for the {label} Vault token")
        ca_file = base / settings["ca_file"] if settings.get("ca_file") else None
        context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        handlers = [HTTPSHandler(context=context), NoRedirect()]
        if urlsplit(self.endpoint).hostname in {"127.0.0.1", "::1", "localhost"}:
            handlers.append(ProxyHandler({}))
        self.opener = build_opener(*handlers)

    def call(self, operation, url_path, payload=None, *, health=False):
        headers = {"Accept": "application/json"}
        if not health:
            headers["X-Vault-Token"] = self.token
            if self.namespace:
                headers["X-Vault-Namespace"] = self.namespace
        if payload is not None:
            headers["Content-Type"] = "application/json"
        data = canonical(payload).encode() if payload is not None else None
        request = Request(f"{self.endpoint}/v1/{url_path}", data=data, headers=headers)
        action = f"{self.label} Vault {operation}"
        try:
            with self.opener.open(request, timeout=15) as response:
                if response.status == 204:
                    return None
                result = json.load(response, parse_float=Decimal)
                return result if health else result["data"]
        except HTTPError as exc:
            with exc:
                raise VaultError(action, exc.code) from None
        except (URLError, HTTPException, OSError, ValueError, KeyError):
            raise MigrationError(f"{action} failed. Check connectivity, TLS, or the KV v2 response.") from None

    def cluster_id(self):
        result = self.call("health check", "sys/health?standbyok=true&perfstandbyok=true", health=True)
        cluster_id = result.get("cluster_id") if isinstance(result, dict) else None
        require(isinstance(cluster_id, str) and cluster_id and not result.get("sealed"),
                f"{self.label} Vault health response has no usable cluster identity")
        return cluster_id

    def verify_mount(self, location):
        result = self.call("KV mount preflight", f"sys/internal/ui/mounts/{location.endpoint('data')}")
        require(isinstance(result, dict) and result.get("type") == "kv"
                and (result.get("options") or {}).get("version") == "2"
                and result.get("path") == f"{location.mount}/",
                f"{self.label} Vault did not resolve {location.mount} as the exact KV v2 mount")

    def read(self, location, version=None):
        query = f"?version={version}" if version else ""
        result = self.call("KV read", location.endpoint("data") + query)
        require(isinstance(result, dict) and isinstance(result.get("data"), dict),
                f"{self.label} Vault did not return a readable KV v2 object")
        metadata = result.get("metadata")
        version = metadata.get("version") if isinstance(metadata, dict) else None
        require(type(version) is int and version > 0, f"{self.label} Vault returned an invalid KV version")
        return Snapshot(result["data"], version)

    def existing(self, location):
        try:
            return self.read(location)
        except VaultError as exc:
            if exc.status != 404:
                raise
        try:
            self.call("metadata read", location.endpoint("metadata"))
        except VaultError as exc:
            if exc.status == 404:
                return None
            raise
        raise MigrationError("Target path already has Vault metadata but its latest version is unreadable")

    def create(self, location, data):
        self.verify_mount(location)
        result = self.call("KV create with CAS=0", location.endpoint("data"),
                           {"options": {"cas": 0}, "data": data})
        require(isinstance(result, dict) and type(result.get("version")) is int and result["version"] == 1,
                f"{self.label} Vault returned an unexpected create result. Inspect the target before retrying.")
        return result


@dataclass(frozen=True)
class Location:
    mount: str
    path: str

    def __post_init__(self):
        vault_path(self.mount)
        vault_path(self.path)

    def endpoint(self, part):
        return f"{vault_path(self.mount)}/{part}/{vault_path(self.path)}"

    def __str__(self):
        return f"{self.mount}/{self.path}"


@dataclass(frozen=True)
class Snapshot:
    data: dict
    version: int


class Kubernetes:
    def __init__(self, binary, context, kubeconfig):
        self.command = [binary, "--context", context, "--request-timeout=15s"]
        if kubeconfig:
            self.command += ["--kubeconfig", kubeconfig]
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("VAULT_", "SOURCE_VAULT_", "TARGET_VAULT_"))}

    def run(self, args, data=None, action=None):
        result = subprocess.run(self.command + args, input=data, text=True,
                                capture_output=True, env=self.env, timeout=25)
        require(result.returncode == 0,
                f"Kubernetes could not {action or args[0]}. Check the context, RBAC, and object state.")
        return result.stdout

    def get(self, kind, ref):
        namespace, name = ref
        args = ["-n", namespace, "get", kind, name, "-o", "json"]
        if kind == "vaultstaticsecret":
            args.append("--show-managed-fields=true")
        return json.loads(self.run(args, action=f"read {kind} {namespace}/{name}"))

    def patch(self, ref, reviewed, changes, *, preview=False):
        namespace, name = ref
        meta = reviewed["metadata"]
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": meta["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": meta["resourceVersion"]},
            {"op": "test", "path": "/spec", "value": reviewed["spec"]},
            *changes,
        ]
        args = ["-n", namespace, "patch", "vaultstaticsecret", name, "--type=json",
                "--patch-file=/dev/stdin", "-o", "json"]
        if preview:
            args.append("--dry-run=server")
        result = self.run(args, data=canonical(patch),
                          action=f"{'preview' if preview else 'patch'} {namespace}/{name} "
                                 "using the reviewed Kubernetes resource version")
        return json.loads(result)


def changed_fields(before, after):
    missing = object()
    return sorted(key for key in before.keys() | after.keys()
                  if before.get(key, missing) != after.get(key, missing))


def source_patch(before, after):
    changed = changed_fields(before, after)
    extra = set(changed) - set(SOURCE_FIELDS)
    require(not extra, "Unsafe update would also change "
            + ", ".join(f"spec.{key}" for key in sorted(extra)))
    operations = []
    for field in SOURCE_FIELDS:
        if field not in changed:
            continue
        path = f"/spec/{field}"
        if field in after:
            operations.append({"op": "replace" if field in before else "add",
                               "path": path, "value": after[field]})
        else:
            operations.append({"op": "remove", "path": path})
    return operations


def guarded_source_patch(before, after, ref):
    namespace, name = ref
    guards = [
        {"op": "test", "path": "/metadata/namespace", "value": namespace},
        {"op": "test", "path": "/metadata/name", "value": name},
    ]
    guards.extend({"op": "test", "path": f"/spec/{key}", "value": before[key]}
                  for key in ("type", *SOURCE_FIELDS) if key in before)
    for key in ("name", "create"):
        guards.append({"op": "test", "path": f"/spec/destination/{key}",
                       "value": before["destination"][key]})
    return guards + source_patch(before, after)


def validate_preview(live, preview, expected_spec, stage="Kubernetes dry run"):
    differences = changed_fields(expected_spec, preview["spec"])
    managed = {"generation", "managedFields", "resourceVersion"}
    old_meta = {key: value for key, value in live["metadata"].items() if key not in managed}
    new_meta = {key: value for key, value in preview["metadata"].items() if key not in managed}
    differences = ([f"spec.{key}" for key in differences]
                   + [f"metadata.{key}" for key in changed_fields(old_meta, new_meta)])
    require(not differences, f"{stage} returned unexpected changes to " + ", ".join(differences))


def synced(resource):
    generation = resource["metadata"]["generation"]
    status = resource.get("status", {})
    return any(condition.get("type") == "SecretSynced" and condition.get("status") == "True"
               and (condition.get("observedGeneration") or status.get("lastGeneration")) == generation
               for condition in status.get("conditions", []))


@dataclass(frozen=True)
class AuthBinding:
    ref: tuple
    namespace: str
    auth_uid: str
    auth_spec: dict
    connection_ref: tuple
    connection_uid: str
    connection_spec: dict
    service_account_uid: str | None


def verify_auth(oc, namespace, value, vault, target=False):
    ref = object_ref(value or vault.default_auth_ref, namespace)
    auth = oc.get("vaultauth", ref)
    spec = auth["spec"]
    require(not auth["metadata"].get("deletionTimestamp"), "The VaultAuth is being deleted")
    require(not spec.get("vaultAuthGlobalRef"), "Resolve VaultAuthGlobal inheritance before using this migration")
    if target and ref[0] != namespace:
        allowed = spec.get("allowedNamespaces") or []
        require(namespace in allowed or allowed == ["*"],
                "The target VaultAuth does not explicitly allow the consuming Kubernetes namespace")

    connection_ref = object_ref(spec.get("vaultConnectionRef") or vault.default_connection_ref, ref[0])
    connection = oc.get("vaultconnection", connection_ref)
    require(not connection["metadata"].get("deletionTimestamp"), "The VaultConnection is being deleted")
    require(address(connection["spec"]["address"]) == vault.address,
            f"{vault.label} Vault address does not match VaultConnection {'/'.join(connection_ref)}")

    service_account_uid = None
    if target:
        require(not connection["spec"].get("skipTLSVerify", False),
                "Target VaultConnection must have TLS verification enabled")
        method = spec.get("method")
        require(method in {"jwt", "kubernetes"},
                "Target VaultAuth must use JWT or Kubernetes auth with a ServiceAccount")
        config = spec.get(method) or {}
        require(spec.get("mount") and config.get("role") and config.get("serviceAccount")
                and not config.get("secretRef"),
                "Target VaultAuth must explicitly select its auth mount, role, and ServiceAccount")
        if method == "jwt":
            audiences = config.get("audiences")
            require(isinstance(audiences, list) and audiences
                    and all(isinstance(aud, str) and aud for aud in audiences),
                    "Target JWT VaultAuth must configure its token audiences")
        sa = oc.get("serviceaccount", (namespace, config["serviceAccount"]))
        require(not sa["metadata"].get("deletionTimestamp"), "The target ServiceAccount is being deleted")
        service_account_uid = sa["metadata"]["uid"]
    return AuthBinding(ref, vault_namespace(spec.get("namespace") or ""), auth["metadata"]["uid"], spec,
                       connection_ref, connection["metadata"]["uid"], connection["spec"], service_account_uid)


def effective_namespace(spec, auth):
    return vault_namespace(spec.get("namespace") or auth.namespace)


def gitops_managed(meta):
    tracked = {"argocd.argoproj.io/tracking-id", "argocd.argoproj.io/installation-id"}
    labels = {"argocd.argoproj.io/instance", "app.kubernetes.io/instance",
              "kustomize.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/name"}
    return (bool(tracked.intersection(meta.get("annotations", {})))
            or bool(labels.intersection(meta.get("labels", {})))
            or any(any(name in field.get("manager", "").lower()
                       for name in ("argocd", "flux", "kustomize-controller", "helm-controller"))
                   for field in meta.get("managedFields", [])))


def verify_secret_owner(secret, resource_uid, resource_name):
    require(not secret["metadata"].get("deletionTimestamp") and not secret.get("immutable"),
            "The destination Kubernetes Secret is terminating or immutable")
    owners = secret["metadata"].get("ownerReferences") or []
    require(len(owners) == 1 and owners[0].get("uid") == resource_uid and owners[0].get("name") == resource_name
            and owners[0].get("kind") == "VaultStaticSecret"
            and owners[0].get("apiVersion", "").startswith("secrets.hashicorp.com/"),
            "Destination Kubernetes Secret must be owned solely by the live VaultStaticSecret")


@dataclass
class Entry:
    ref: tuple
    destination: str
    source_path: Location
    target_path: Location
    uid: str
    before: dict
    after: dict
    original_secret: dict
    source_snapshot: Snapshot
    target_snapshot: Snapshot | None
    source_auth: AuthBinding
    target_auth: AuthBinding
    gitops: bool

    @property
    def name(self):
        return "/".join(self.ref)

    @property
    def secret_ref(self):
        return self.ref[0], self.destination

    @property
    def pinned(self):
        return self.before.get("version") or None


def read_entry(oc, source, target, row):
    ref = object_ref(f'{row["namespace"]}/{row["vault_static_secret"]}', "")
    source_path = Location(row["source"]["mount"], row["source"]["path"])
    target_path = Location(row["target"]["mount"], row["target"]["path"])
    resource = oc.get("vaultstaticsecret", ref)
    meta, spec = resource["metadata"], resource["spec"]
    dest = spec.get("destination", {})
    require(spec.get("type") == "kv-v2", "Current VaultStaticSecret must use KV v2")
    require(spec.get("mount") == source_path.mount and spec.get("path") == source_path.path,
            "Live source mount and path differ from inventory")
    require(dest.get("create") is True and dest.get("name") == row["destination_secret"],
            "A VSO-created destination Secret matching the inventory is required")
    require(not meta.get("deletionTimestamp") and synced(resource),
            "Source VaultStaticSecret must be active with a current SecretSynced=True")
    require(not spec.get("rolloutRestartTargets") or row.get("allow_rollout_restart"),
            "VSO can restart workloads during cutover. Confirm the restart window and explicitly approve it in the inventory.")
    transformation = dest.get("transformation") or {}
    require(not transformation.get("templates") and not transformation.get("transformationRefs"),
            "This sync uses VSO templates or transformation references. Validate its rendered output in a separate rehearsal.")

    old_auth = verify_auth(oc, ref[0], spec.get("vaultAuthRef"), source)
    new_auth = verify_auth(oc, ref[0], row["target"]["vault_auth_ref"], target, target=True)
    require(old_auth.ref != new_auth.ref, "Prepare a separate target VaultAuth before migration")
    require(effective_namespace(spec, old_auth) == source.namespace,
            "The effective source Vault namespace differs from inventory")

    secret = oc.get("secret", (ref[0], dest["name"]))
    verify_secret_owner(secret, meta["uid"], meta["name"])
    require(secret.get("type") == (dest.get("type") or "Opaque"),
            "The live Kubernetes Secret type differs from the VSO destination type")
    source.verify_mount(source_path)
    target.verify_mount(target_path)
    old_snapshot = source.read(source_path, spec.get("version"))
    verify_source_baseline(secret, old_snapshot, transformation)
    new_snapshot = target.existing(target_path)
    require(new_snapshot is None or canonical(new_snapshot.data) == canonical(old_snapshot.data),
            "Target already contains a different value. Resolve the collision before migrating.")

    before = spec
    after = dict(spec)
    after.update(mount=target_path.mount, path=target_path.path,
                 vaultAuthRef="/".join(new_auth.ref) if new_auth.ref[0] != ref[0] else new_auth.ref[1])
    if effective_namespace(after, new_auth) != target.namespace:
        if target.namespace:
            after["namespace"] = target.namespace
        else:
            require(not new_auth.namespace,
                    "Use a root VaultAuth for a root Vault target; omitting spec.namespace would inherit the auth namespace")
            after.pop("namespace", None)
    if spec.get("version"):
        after["version"] = new_snapshot.version if new_snapshot else 1
    source_patch(before, after)

    return Entry(ref, dest["name"], source_path, target_path, meta["uid"], before, after,
                 secret, old_snapshot, new_snapshot, old_auth, new_auth, gitops_managed(meta))


def raw_envelope(data):
    if "_raw" not in data:
        return None
    try:
        raw = json.loads(base64.b64decode(data["_raw"], validate=True), parse_float=Decimal)
    except (ValueError, TypeError):
        return None
    if (isinstance(raw, dict) and set(raw) == {"data", "metadata"}
            and isinstance(raw["data"], dict) and isinstance(raw["metadata"], dict)):
        return raw
    return None


def verify_source_baseline(secret, snapshot, transformation):
    data = secret.get("data") or {}
    raw = raw_envelope(data)
    if raw is not None:
        require(canonical(raw["data"]) == canonical(snapshot.data)
                and raw["metadata"].get("version") == snapshot.version,
                "Destination Kubernetes Secret is behind or differs from its source Vault version. Wait for a fresh sync.")
        if not transformation.get("includes") and not transformation.get("excludes"):
            require(set(data) - {"_raw"} == set(snapshot.data),
                    "Destination Kubernetes Secret keys differ from the unfiltered source Vault payload.")
            require(all(data.get(key) == base64.b64encode(value.encode()).decode("ascii")
                        for key, value in snapshot.data.items() if isinstance(value, str)),
                    "Destination Kubernetes Secret values differ from the unfiltered source Vault payload.")
        return
    require(not transformation.get("includes") and not transformation.get("excludes")
            and "_raw" not in data and all(isinstance(value, str) for value in snapshot.data.values()),
            "Cannot verify the current Secret against Vault; use a rehearsal that compares the rendered Secret.")
    expected = {key: base64.b64encode(value.encode()).decode("ascii") for key, value in snapshot.data.items()}
    require(data == expected,
            "Destination Kubernetes Secret differs from its source Vault payload. Wait for a fresh sync.")


def comparable_data(data):
    data = dict(data)
    raw = raw_envelope(data)
    if raw is not None:
        data["_raw"] = canonical({"data": raw["data"]})
    return data


def matches_destination(entry, secret, *, migrated=False):
    original = entry.original_secret
    original_data = original.get("data", {})
    current_data = secret.get("data", {})
    if migrated:
        original_data, current_data = map(comparable_data, (original_data, current_data))
    return (secret["metadata"]["uid"] == original["metadata"]["uid"]
            and secret.get("type") == original.get("type")
            and original_data == current_data)


def verify_bindings(oc, source, target, entry):
    old_auth = verify_auth(oc, entry.ref[0], entry.before.get("vaultAuthRef"), source)
    new_auth = verify_auth(oc, entry.ref[0], entry.after["vaultAuthRef"], target, target=True)
    require(old_auth == entry.source_auth and new_auth == entry.target_auth,
            f"VaultAuth, VaultConnection or ServiceAccount changed for {entry.name}. Run a fresh plan.")


def current_resource(oc, entry, direct=False):
    live = oc.get("vaultstaticsecret", entry.ref)
    require(live["metadata"]["uid"] == entry.uid and live["spec"] == entry.before
            and not live["metadata"].get("deletionTimestamp") and synced(live),
            f"{entry.name} changed or stopped syncing after review. Run a fresh migration plan.")
    if direct:
        require(not gitops_managed(live["metadata"]),
                f"GitOps ownership detected for {entry.name}. Use the GitOps patch.")
    secret = oc.get("secret", entry.secret_ref)
    verify_secret_owner(secret, entry.uid, entry.ref[1])
    require(matches_destination(entry, secret),
            f"Destination Secret for {entry.name} changed after review. Run a fresh migration plan.")
    return live


def verify_clusters(source, target, expected=None):
    identities = (source.cluster_id(), target.cluster_id())
    require(identities[0] != identities[1], "Source and target Vault endpoints resolve to the same cluster ID")
    require(expected is None or identities == expected, "A Vault cluster identity changed after review. Run a fresh plan.")
    return identities


def verify_vault_copies(source, target, entry):
    source.verify_mount(entry.source_path)
    target.verify_mount(entry.target_path)
    current = source.read(entry.source_path, entry.pinned)
    require(current.version == entry.source_snapshot.version
            and canonical(current.data) == canonical(entry.source_snapshot.data),
            f"Source Vault changed for {entry.name}. Pause writes and run a fresh plan.")
    version = entry.after.get("version") or None
    prepared = target.read(entry.target_path, version)
    require(canonical(prepared.data) == canonical(current.data),
            f"Target payload differs for {entry.name}")
    if entry.target_snapshot:
        require(prepared.version == entry.target_snapshot.version,
                f"Target version changed for {entry.name}. Run a fresh plan.")



def configure_console():
    LOG.setLevel(logging.INFO)
    LOG.propagate = False
    progress = logging.StreamHandler(sys.stdout)
    progress.addFilter(lambda record: record.levelno < logging.ERROR)
    errors = logging.StreamHandler(sys.stderr)
    errors.setLevel(logging.ERROR)
    errors.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    LOG.addHandler(progress)
    LOG.addHandler(errors)


def enable_file_log(directory, mode):
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        started = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        fd, path = tempfile.mkstemp(prefix=f"{mode}-{started}-", suffix=".log", dir=directory)
        os.close(fd)
        handler = logging.FileHandler(path, encoding="utf-8")
    except OSError:
        raise MigrationError(f"Cannot create log in {directory}. Check path and permissions.") from None
    formatter = logging.Formatter("%(asctime)sZ %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
    formatter.converter = time.gmtime
    handler.setFormatter(formatter)
    LOG.addHandler(handler)
    LOG.info("Log file: %s", path)


def confirm(action):
    LOG.info("Awaiting confirmation: %s", action)
    try:
        answer = input("Type yes to continue: ")
    except EOFError:
        answer = ""
    require(answer.strip() == "yes", "Stopped at confirmation. Completed steps remain in place.")
    LOG.info("Confirmed.")


def write_patches(entries, out):
    # Both directories are staged only after the entire batch has verified.
    # Publish rollback first so it is available whenever cutover is visible.
    with tempfile.TemporaryDirectory(prefix=".verified-patches-", dir=out) as staging:
        for folder in ("rollback", "cutover"):
            path = Path(staging) / folder
            path.mkdir(mode=0o700)
            for entry in entries:
                before, after = (entry.before, entry.after) if folder == "cutover" else (entry.after, entry.before)
                operations = guarded_source_patch(before, after, entry.ref)
                output_file = path / ("--".join(entry.ref) + ".yaml")
                with output_file.open("x", encoding="utf-8") as handle:
                    handle.write(f"# JSON Patch for VaultStaticSecret {entry.name}\n")
                    absent = [f"spec.{key}" for key in SOURCE_FIELDS if key not in before]
                    if absent:
                        handle.write(f"# Before applying, confirm still absent: {', '.join(absent)}\n")
                    for operation in operations:
                        handle.write(f'- op: {operation["op"]}\n  path: {operation["path"]}\n')
                        if "value" in operation:
                            handle.write(f'  value: {json.dumps(operation["value"])}\n')
        for folder in ("rollback", "cutover"):
            (Path(staging) / folder).rename(out / folder)
            for output_file in sorted((out / folder).glob("*.yaml")):
                LOG.info("Generated %s YAML patch: %s", folder, output_file)
    LOG.info("Patches written. Cutover: %s | Rollback: %s", out / "cutover", out / "rollback")


def wait_for_sync(oc, entry, desired, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        live = oc.get("vaultstaticsecret", entry.ref)
        require(live["metadata"]["uid"] == entry.uid and live["spec"] == desired,
                f"{entry.name} changed during reconciliation")
        if synced(live):
            secret = oc.get("secret", entry.secret_ref)
            verify_secret_owner(secret, entry.uid, entry.ref[1])
            require(matches_destination(entry, secret, migrated=True),
                    f"Destination Secret UID, type, keys, or payload changed for {entry.name}")
            return
        time.sleep(2)
    raise MigrationError(f"Timed out waiting for a fresh SecretSynced=True on {entry.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["plan", "migrate"])
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--context", required=True, help="explicit Kubernetes workload context")
    parser.add_argument("--kubeconfig")
    parser.add_argument("--kubectl", "--oc", dest="kubectl", default="kubectl",
                        help="Kubernetes CLI executable, such as kubectl or oc")
    parser.add_argument("--out", type=Path, help="new directory for generated YAML patches")
    parser.add_argument("--log-dir", type=Path,
                        help="run log directory (default for migrate: migration-logs next to --out)")
    parser.add_argument("--apply", action="store_true", help="opt in to a confirmed live cutover")
    parser.add_argument("--allow-loopback-api", action="store_true", help="local port-forward lab only")
    parser.add_argument("--timeout", type=int, default=120, help="seconds to wait per live reconciliation")
    args = parser.parse_args()
    require(args.mode == "migrate" or not args.apply, "--apply is only available in migrate mode")
    require(args.mode != "migrate" or args.out, "Provide --out with a new directory in migrate mode")
    out = args.out.resolve() if args.out else None
    log_dir = args.log_dir
    if log_dir is None and args.mode == "migrate":
        log_dir = out.parent / "migration-logs"
    if log_dir is not None:
        log_dir = log_dir.resolve()
        require(out is None or (out != log_dir and out not in log_dir.parents),
                "Choose a --log-dir outside the new --out directory")
        enable_file_log(log_dir, args.mode)
    LOG.info("Started %s in Kubernetes context %s", args.mode, args.context)
    if out is not None:
        LOG.info("Patch output directory: %s", out)
    require(out is None or not out.exists(), "--out already exists; choose a fresh directory")
    require(args.timeout > 0, "--timeout must be positive")

    config = load_config(args.inventory)
    source = Vault(config["source"], "Source", args.inventory.resolve().parent, args.allow_loopback_api)
    target = Vault(config["target"], "Target", args.inventory.resolve().parent, args.allow_loopback_api)
    require(source.address != target.address and source.endpoint != target.endpoint,
            "Source and target must route to separate Vault clusters")
    identities = verify_clusters(source, target)
    oc = Kubernetes(args.kubectl, args.context, args.kubeconfig)
    oc.env.pop(config["source"]["token_env"], None)
    oc.env.pop(config["target"]["token_env"], None)
    LOG.info("Source Vault: %s (cluster %s)", source.address, identities[0])
    LOG.info("Target Vault: %s (cluster %s)", target.address, identities[1])
    entries = []
    for row in config["secrets"]:
        try:
            entries.append(read_entry(oc, source, target, row))
        except MigrationError as exc:
            raise MigrationError(f'{row["namespace"]}/{row["vault_static_secret"]}: {exc}') from None

    if args.apply:
        require(not any(entry.gitops for entry in entries), "GitOps ownership detected. Use the GitOps patch.")
    for entry in entries:
        operation = "reuse matching target" if entry.target_snapshot else "create target with CAS=0"
        LOG.info("%s: %s -> %s (%s); Kubernetes Secret %s",
                 entry.name, entry.source_path, entry.target_path, operation, entry.destination)
        LOG.info("  VaultAuth: %s -> %s", entry.before.get("vaultAuthRef", "(default)"),
                 entry.after["vaultAuthRef"])
        LOG.info("  Current source fields (omitted fields are absent): %s",
                 canonical({key: entry.before[key] for key in SOURCE_FIELDS if key in entry.before}))
        LOG.info("  Fields to change: %s",
                 ", ".join(op["path"] for op in source_patch(entry.before, entry.after)))
    defaults = set()
    for entry in entries:
        if not entry.before.get("vaultAuthRef"):
            defaults.add(("VaultAuth", "/".join(entry.source_auth.ref)))
        for binding in (entry.source_auth, entry.target_auth):
            if not binding.auth_spec.get("vaultConnectionRef"):
                defaults.add(("VaultConnection", "/".join(binding.connection_ref)))
    if defaults:
        LOG.warning("Configured VSO defaults: %s", ", ".join(f"{kind} {ref}" for kind, ref in sorted(defaults)))
    if args.mode == "plan":
        LOG.info("Read-only plan complete.")
        return

    if defaults:
        confirm("Confirm the listed default resources are in the active VSO operator namespace for this workload context")
    confirm(f"Prepare output directory {out}. Cutover and rollback patches are published after all copies verify.")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for entry in entries:
        if entry.target_snapshot is None:
            action = f"Copy {entry.source_path} to {entry.target_path} for {entry.name}"
        else:
            action = (f"Reuse {entry.target_path} version {entry.target_snapshot.version} for {entry.name}. "
                      "Confirm the target belongs to this workload.")
        confirm(action)
        verify_clusters(source, target, identities)
        current_resource(oc, entry, direct=args.apply)
        verify_bindings(oc, source, target, entry)
        if entry.target_snapshot is None:
            source.verify_mount(entry.source_path)
            current = source.read(entry.source_path, entry.pinned)
            require(current.version == entry.source_snapshot.version
                    and canonical(current.data) == canonical(entry.source_snapshot.data),
                    f"Source Vault changed for {entry.name}. Run a fresh plan.")
            written = target.create(entry.target_path, current.data)
            entry.target_snapshot = Snapshot(current.data, written["version"])
        verify_vault_copies(source, target, entry)
        LOG.info("Verified Vault payload for %s.", entry.name)

    verify_clusters(source, target, identities)
    for entry in entries:
        current_resource(oc, entry, direct=args.apply)
        verify_bindings(oc, source, target, entry)
        verify_vault_copies(source, target, entry)
    write_patches(entries, out)

    if not args.apply:
        LOG.info("Vault copy verified. Use the patches in %s for GitOps review.", out / "cutover")
        return

    for entry in entries:
        confirm(f"Switch {entry.name} to the target Vault in context {args.context}")
        verify_clusters(source, target, identities)
        verify_vault_copies(source, target, entry)
        verify_bindings(oc, source, target, entry)
        live = current_resource(oc, entry, direct=True)
        changes = source_patch(entry.before, entry.after)
        preview = oc.patch(entry.ref, live, changes, preview=True)
        validate_preview(live, preview, entry.after)
        LOG.info("Kubernetes dry run confirmed only the planned source fields change for %s.", entry.name)
        try:
            result = oc.patch(entry.ref, live, changes)
            validate_preview(live, result, entry.after, stage="Kubernetes live write")
            wait_for_sync(oc, entry, entry.after, args.timeout)
        except (MigrationError, subprocess.TimeoutExpired) as exc:
            detail = str(exc) if isinstance(exc, MigrationError) else "Kubernetes write or verification timed out"
            raise MigrationError(f"{detail}. Inspect the live resource and review the rollback patch "
                                 f"in {out / 'rollback'}.") from None
        LOG.info("Verified fresh sync and preserved destination Secret UID, type, and payload for %s.", entry.name)
    LOG.info("Live cutover complete for %d VaultStaticSecret resource(s). Rollback YAML: %s",
             len(entries), out / "rollback")


if __name__ == "__main__":
    configure_console()
    try:
        main()
    except MigrationError as exc:
        LOG.error("Migration stopped: %s", exc)
        sys.exit(1)
    except KeyboardInterrupt:
        LOG.error("Migration interrupted. Review the current state before continuing.")
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        LOG.error("Migration stopped: %s. Check inventory, tool availability, and timeouts.", type(exc).__name__)
        sys.exit(1)
