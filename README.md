# Vault KV v2 migrator for VSO

[![Tests](https://github.com/fphilippon/vault-kv-vso-migrator/actions/workflows/ci.yml/badge.svg)](https://github.com/fphilippon/vault-kv-vso-migrator/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

Copy static KV v2 secrets between Vault clusters and switch existing Vault Secrets Operator (VSO) syncs to the new source. Applications keep using the same Kubernetes Secret names and keys.

## Prerequisites

- Python 3.10+ and a Kubernetes CLI on Linux or macOS. Use `--kubectl oc` on OpenShift.
- A healthy VaultStaticSecret that solely owns its mutable destination Secret.
- A target KV v2 mount and a separate, TLS-verified VaultConnection and VaultAuth. The target auth uses JWT or Kubernetes auth with a ServiceAccount. JWT auth requires explicit audiences matching the Vault role.
- A source Vault token with read permission on the selected data paths and a target token with read and create permissions on the new data paths and read permission on their metadata. Both Vault health endpoints must be reachable.
- Kubernetes read access to the relevant VSO resources, target ServiceAccount, and destination Secret. Direct cutover also requires patch permission.

The example uses root Vault namespaces. For a namespaced path, set the effective Vault data namespace in the corresponding connection entry. For a private CA, set `ca_file` to the PEM path relative to the inventory. Prefer explicit VaultAuth and VaultConnection references. For existing VSO defaults, confirm the operator namespace and use `<operator-namespace>/default` as `default_auth_ref` or `default_connection_ref`.

## Plan and copy

Start with one secret. Pause writes, rotation, and changes to its VSO routing during the cutover.

    cp inventory.example.json inventory.json
    kubectl config get-contexts
    export WORKLOAD_CONTEXT='your-workload-context'

Fill in the source and target addresses, the existing VaultStaticSecret and destination names, and the Vault mount and path on each side. Set `SOURCE_VAULT_TOKEN` and `TARGET_VAULT_TOKEN` securely in your shell.

    python3 migrate.py plan --inventory inventory.json \
      --context "$WORKLOAD_CONTEXT" --log-dir migration-logs

    python3 migrate.py migrate --inventory inventory.json \
      --context "$WORKLOAD_CONTEXT" --out migration-run-01 \
      --log-dir migration-logs

`plan` reads the live resources and Vault entries. `migrate` asks before every copy or reuse. A new copy uses compare-and-set with `cas=0`. An existing target requires an identical payload and your confirmation. Cutover and rollback YAML are published after every entry verifies. If a batch stops partway through, rerun with a fresh output directory to reuse completed copies. Logs report paths and verification results. Vault payloads and tokens stay in memory.

## Cut over and roll back

1. Test the target VaultAuth and path with a temporary VSO sync using the intended workload identity. Confirm TLS, authentication, and access to the expected keys.
2. Rerun the plan. Use the `cutover/` YAML to review the source-field changes and update the existing VaultStaticSecret in Git. Review the rendered diff, including the presence or absence of its namespace and pinned version, then sync the change.
3. Confirm `SecretSynced=True` for the new generation, check the destination Secret UID and data, and smoke-test the application.
4. To roll back, verify the original Vault credential is still valid, restore the reviewed source fields from `rollback/`, and repeat the sync checks.

For an unmanaged resource, add `--apply` to `migrate` to preview and confirm each live cutover. Generated files are field-level JSON Patch documents written in YAML. The script checks the reviewed resource version for direct writes. VSO may refresh metadata in the generated `_raw` entry, such as the version and creation time.

The migrator copies the selected KV v2 payload. Plan separate handling for version history, Vault metadata, and VSO templates or transformation references. If the sync has `rolloutRestartTargets`, approve the restart window explicitly by setting `allow_rollout_restart: true` on that mapping.

## Tests

    python3 -m unittest discover -s tests -v
