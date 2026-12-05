# Reusable Fedora bootc base

A Fedora 46 development bootc foundation for multiple hosts. Universal prerequisites live here; Oracle applications and role-specific settings belong in `iac-oracle`.

## Image contents

- Fedora bootc base pinned by its multi-architecture manifest digest.
- Podman/Quadlet, SSH, sudo, firewalld and Python/SELinux bindings for Ansible.
- Key-only SSH: no password or keyboard-interactive authentication.
- SSH-only base default firewall zone (derived images add role-specific ports), with firewalld enabled at boot.
- Private runtime-input directories declared by tmpfiles and an image-era MOTD.
- First-boot identity bootstrap service and a separate root deployment unit with exact-unit polkit authorization.
- SSH enabled at boot; the independent bootc update timer masked so Actions/Ansible controls releases.
- Upstream composefs and read-only sysroot settings preserved. No transient writable root overlay is enabled by this project.

No workloads, real Oracle credentials, actual account names/keys, hostname, WARP, SSO or deferred health-reporting service is included. Provisioning supplies a root-owned host-only bundle before first boot; the enabled bootstrap service creates the break-glass and deployment identities. Firewall role-specific ports belong in a derived image. Human/deployment usernames and public keys are supplied at first provisioning. Emergency sudo belongs only to the break-glass account; the deployment account has no sudo and can start only `iac-deploy.service` through polkit. Existing interface/NetworkManager zone assignments must be checked in VM testing because explicit assignments can override the default zone.

## What immutable means here

The OS is image-owned/read-only when booted, rather than configured with host-side package installs. `/etc` retains the upstream persistent configuration semantics; `/var` remains writable for application data, container storage and secrets. Image rollback does not rewind that data. Tightening `/etc` to transient mode is a separate decision after provisioning/identity and secret handling are defined.

Alloy and the CrowdSec firewall bouncer ship in the base alongside the Fedora OCI CLI. The build verifies the Alloy and bouncer release checksums for amd64 and arm64. Host roles provide configuration and enable the agents when their endpoints and credentials are ready.

Packages are installed during image build. The Fedora base is digest-pinned; additional RPMs resolve from Fedora repositories at build time, so this is not yet a fully frozen RPM snapshot.

## Local development on macOS

Use Apple containers from this repository directory:

```sh
container build --target test --tag local/iac-bootc:test --file Containerfile .
container build --target runtime --tag local/iac-bootc:dev --file Containerfile .
container run --rm --network=none \
  --mount type=bind,source="$PWD/scripts",target=/checks,readonly \
  local/iac-bootc:dev bash /checks/check-image.sh
```

On Fedora, use Podman with the same targets. These are isolated development checks, not production image promotion. Running an image as a container does not prove OS bootability or enforce its deployed read-only root semantics.

## GitHub Actions

`image.yml` explicitly builds the test and runtime targets on native amd64/arm64 runners, runs checks against the actual runtime artifact and scans its OCI image layout with the Grype release bundled by the SHA-pinned Anchore download action. Dependabot checks that action weekly. The scan requires Grype to identify Fedora and blocks fixable HIGH/CRITICAL vulnerabilities. Main publishes architecture candidates and assembles a combined digest only after both jobs pass; PRs do not publish. No host is contacted.

This is a bootstrap candidate-building workflow. It must be exercised on GitHub after this repository is created and the source is published. Establish its conventions in this repository before later extracting common implementation into `iac-ci`. Auto-merge policy, base-update PR creation in `iac-oracle`, VM boot/upgrade/rollback tests and deployment automation are not yet implemented. Candidate publication is not production promotion; do not deploy a candidate before those VM checks and host provisioning are established.

## Prior experiments

Previous working files, including nested projects and old deployment workflows, were preserved under the organizing workspace's ignored `local/repository-backups/iac-bootc-experiment-20261203T011641Z/`. This repository's independent `.git` was retained. No previous implementation files were copied into this fresh base.

## Initial verification

The arm64 development image `local/iac-bootc:dev` built and passed runtime checks on Apple containers on 2026-12-02. Its OCI index digest is `sha256:48ffaf897f8ad79c6d8c922625fef3c28cde6a338698e68357cd8cef077045f0`. bootc lint passed 14 checks, skipped one and emitted no warnings. This is not yet a boot-tested or vulnerability-scanned production artifact.

## Deployment-time configuration

The image contains defaults, units and nonsecret templates. Actions/Ansible retrieves the host-role secret bundle and supplies runtime inputs around image staging/activation; bootc itself does not template secrets into the OS image. Containers use named Podman secrets, while host services need systemd credentials or a restricted native-config interface. `/var/lib/iac/credentials` and `/var/lib/iac/releases` are root-only runtime directories; no secret values are created at image build time. Their rotation and rollback lifecycle must be coordinated with the image release. The two systemd entry points, identity bootstrap and constrained OS request handler are implemented; the generic base disables image deployment until a derived role supplies repository/signature policy. Workload credential injection and the complete release/recovery chain remain pending.

The subsequent base-checklist slice also built and passed runtime configuration checks as `local/iac-bootc:base-checklist` (arm64 OCI index `sha256:5216b4a6c17adf690b605903f77572a4e3056d8a816c202df538056b2a6db2fa`). Its explicit default firewall, private runtime directory creation and existing base checks pass; booted networking and privilege-boundary validation remain outstanding.

## Bootstrap and mock bundle

See [bootstrap and systemd deployment](docs/bootstrap.md) for the Oracle bundle fields, first-boot seeding, unit permission boundary and current limitations. Generate disposable test inputs with `python3 scripts/mock-bundle.py`; outputs stay under ignored `local/mock-bootstrap/` and must never be used for production. The deployment private key is controller-only, and the break-glass key is separate.
