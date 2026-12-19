# Bootstrap bundle and systemd deployment

The image contains the service code and policy, not host identities or private keys.

## Oracle bundle to create

Start from [`examples/oracle-bundle.example.json`](../examples/oracle-bundle.example.json). Replace every placeholder before storing the JSON as the initial Oracle Vault secret value. Version 1 defines the identity bootstrap contract only; application/Alloy/bouncer secrets will get their own explicit runtime contract when those components are implemented.

| Field | Meaning / destination |
| --- | --- |
| `schema_version` | Oracle envelope version, currently `1` |
| `host.schema_version` | Host bootstrap format, currently `1` |
| `host.identity.break_glass.username` | Your emergency admin account name |
| `host.identity.break_glass.authorized_keys` | Your public SSH keys only; keep the matching private keys separately |
| `host.identity.deployment.username` | Non-admin automation account name |
| `host.identity.deployment.authorized_keys` | Separate deployment public keys, never shared with break-glass |
| `controller.deployment_ssh_private_key` | Matching private key for Actions to SSH as the deployment user; never installed on the host |

The host schema rejects controller/private-key fields, unknown fields, reserved or duplicate usernames, multiline/option-prefixed SSH keys, and public-key reuse across the two roles. Public keys receive additional validation by `ssh-keygen` before any accounts are changed.

## Disposable local mock

```sh
python3 scripts/mock-bundle.py
```

This creates ignored `local/mock-bootstrap/` with:

- `oracle-bundle.json`: representative envelope with a disposable deployment private key.
- `host-bundle.json`: host-only input containing usernames and public keys.
- `deployment_ed25519` and `.pub`: disposable Actions test keypair.
- `breakglass_ed25519` and `.pub`: separate disposable emergency test keypair.

Validate a generated or filled-in Oracle envelope without applying it:

```sh
python3 scripts/validate-bundle.py local/mock-bootstrap/oracle-bundle.json
# Optionally export a NEW host-only file for the provisioner:
python3 scripts/validate-bundle.py local/mock-bootstrap/oracle-bundle.json \
  --host-output local/mock-bootstrap/validated-host-bundle.json
```

The validator checks that the controller private key matches a deployment public key, validates both public-key sets and can export only the host subsection. It never prints keys and never changes host accounts. The controller key must be usable noninteractively; a separate encrypted-key/passphrase contract is not implemented yet. Output refuses to overwrite an existing file.

Generated private files are mode 0600 and the output directory is 0700. The generator refuses to overwrite an existing directory. These are test-only credentials, not production defaults. Only placeholder examples are committed; generated fixtures are ignored and excluded from the image context. Apple container uses `Containerfile.dockerignore`, a symlink to the single maintained `.containerignore` policy also used by Podman.

## First-install sequence

1. Actions/the provisioner retrieves the initial Oracle bundle using its existing OCI credentials.
2. Extract only `host`. Write that JSON to the installed host's persistent `/var/lib/iac/bootstrap/bundle.json`, owned by root and mode 0600. The provisioner must use the correct installed-root/mount layout for bootc; do not assume a generic cloud-init or disk path. Oracle disk/provisioning integration is still pending.
3. At first boot, enabled `iac-bootstrap.service` runs as root after tmpfiles and before SSH. It validates the bundle and provisions the identities, keys, groups and emergency sudo policy.
4. The break-glass account has emergency passwordless sudo. The deployment account has locked password authentication, no sudo grant and no wheel/Docker membership. Both use SSH public-key authentication. Deployment SSH disables forwarding, PTY and user rc execution.
5. Root writes a completion marker. Normal boots do not reapply identities; changes/rotation to the break-glass identity require the separate emergency/provisioning path. Bootstrap cannot rename/adopt arbitrary existing accounts. Its private state allows retry of an interrupted initial setup with the same identities.

This gets the first access keys onto the host without relying on an SSH session that cannot yet exist. The controller section/private key is not part of the installed bootstrap file. The break-glass key is not used for routine releases.

## Legacy deployment request interface

The deployment account may upload a bounded JSON request to `/var/spool/iac-deploy/request.json` (mode 0600, owned by that account) and run:

```sh
systemctl --no-ask-password start iac-deploy.service
```

Upload atomically using a temporary file and rename in that directory to avoid partial requests. [`examples/deployment-request.example.json`](../examples/deployment-request.example.json) shows the fields. Requests select a digest and `stage`/`apply`; they cannot contain identity changes, commands, paths, environment overrides, arbitrary unit definitions or secret-file writes.

Polkit permits members of `iac-deploy` to **start that exact system unit only** and denies other privileged polkit actions for that group. Stop/restart, other units, enabling units, transient root units and direct privileged bootc are not delegated. The unit has a fixed root-owned entry point and fixed input path; Ansible remains unprivileged and triggers the unit rather than using general `become`.

The service serializes with bootstrap/other requests, validates ownership/permissions and the request contract, checks the booted/staged image, and invokes bootc without a shell. A different already-staged image is rejected. Reused request IDs cannot silently change inputs. Interrupted requests need a new request ID after release-state review. The helper does not print bundle/key values. Standard OS account audit records do contain usernames; those records are not secret-value dumps.

## Fail-closed host-role policy

The generic base ships deployment **disabled** in `/usr/share/iac/deployment-policy.json`. A derived image must declare the exact GHCR image repository and whether apply/reboot is enabled. It must also install an explicit `signedBy`/`sigstoreSigned` container policy for that repository. The service invokes bootc with signature-policy enforcement and retains the previous image reference. No floating tags, arbitrary repositories or signature-verification bypass are accepted.

Signature keys/identity, Oracle credential materialization, activation timing/proof, post-reboot health verification and recovery integration are still outstanding. Keep deployment disabled until those contracts and the Oracle role are ready. `stage` only prepares an OS update; `apply` may disconnect SSH by rebooting. A systemd job/command return is not proof that the new image booted successfully.

The current service handles the bootstrap identities and OS image request boundary. It does not yet populate workload Podman secrets or host-service credentials. Do not enable apply for an unprepared workload image. Routine activation is planned through the host-owned updater documented in `iac-workspace/docs/decisions/0008-host-pull-delivery.md`. The legacy request interface remains disabled by default and has no unauthenticated timing-override field.

## Test scope

The test target passes 21 Python tests covering setup-tool export/key matching as well as schemas, file protections, image/signature-policy restrictions and mocked bootc calls. The shipped polkit rule is exercised with a JS policy harness. The test image creates real disposable accounts and keys, checks emergency sudo versus deployment denial, and verifies SSH group policy. Unit definitions are checked with systemd-analyze. `tests/check-systemd.sh`, run as root with `IAC_DISPOSABLE_TEST=1` inside a disposable systemd environment already seeded with the mock host bundle, also exercised first-boot bootstrap and exact-unit polkit allow/deny behavior in an isolated Apple container. SELinux, the actual bootc kernel/mount lifecycle and update/recovery still require booted-VM validation before production use.
