# Fedora bootc image reference

## Image contents

- Fedora bootc base pinned by its multi-architecture manifest digest.
- Podman/Quadlet, SSH, sudo, firewalld and Python/SELinux bindings for Ansible.
- Key-only SSH: no password or keyboard-interactive authentication.
- SSH-only base default firewall zone (derived images add role-specific ports), with firewalld enabled at boot.
- Private runtime-input directories declared by tmpfiles and an image-era MOTD.
- First-boot identity bootstrap service and a separate root deployment unit with exact-unit polkit authorization.
- SSH is enabled at boot. The distribution bootc update timer is masked so it cannot compete with the planned host-owned activation path.
- Upstream composefs and read-only sysroot settings preserved. No transient writable root overlay is enabled by this project.

No workloads, real Oracle credentials, actual account names/keys, hostname, WARP, SSO or deferred health-reporting service is included. Provisioning supplies a root-owned host-only bundle before first boot; the enabled bootstrap service creates the break-glass and deployment identities. Firewall role-specific ports belong in a derived image. Human/deployment usernames and public keys are supplied at first provisioning. Emergency sudo belongs only to the break-glass account; the deployment account has no sudo and can start only `iac-deploy.service` through polkit. Existing interface/NetworkManager zone assignments must be checked in VM testing because explicit assignments can override the default zone.

## What immutable means here

The booted OS is image-owned and read-only. Packages are installed at image build time. `/etc` retains the upstream persistent configuration semantics; `/var` remains writable for application data, container storage and secrets. Image rollback does not rewind that data. Tightening `/etc` to transient mode is a separate decision after provisioning/identity and secret handling are defined.

Alloy and the CrowdSec firewall bouncer ship in the base alongside the Fedora OCI CLI. The build verifies the Alloy and bouncer release checksums for amd64 and arm64. Host roles provide configuration and enable the agents when their endpoints and credentials are ready.

Packages are installed during image build. The Fedora base is digest-pinned; additional RPMs resolve from Fedora repositories at build time, so this is not yet a fully frozen RPM snapshot.

## GitHub Actions

`image.yml` builds the test and runtime targets on native amd64 and arm64 runners, checks the runtime artifact, and scans its OCI image layout with the Grype release bundled by the SHA-pinned Anchore download action. Dependabot checks that action weekly. Candidate builds require a completed scan that identifies Fedora. Fixable high and critical findings appear as warnings in the workflow and require review before promotion. Scanner errors and invalid or unrecognized reports still fail the job. Main publishes architecture candidates and assembles a combined digest after both jobs pass. PRs run validation without publishing.

The workflow produces candidate images. Host activation policy is shared across repositories and is defined in `iac-workspace/docs/decisions/0008-host-pull-delivery.md`. VM boot, upgrade, rollback, and the routine host-owned updater remain separate implementation and validation work.

## Runtime configuration

The image contains defaults, units, and nonsecret templates. Provisioning supplies host identity data. Workloads consume named Podman secrets, and host services require systemd credentials or restricted native configuration. `/var/lib/iac/credentials` and `/var/lib/iac/releases` are root-only runtime directories. Their rotation and rollback lifecycle must be coordinated with the image release. The identity bootstrap and legacy constrained OS request handler are described in [bootstrap](bootstrap.md). The generic base disables the request handler until a derived role supplies repository and signature policy.

## Prior experiments

Previous working files, including nested projects and old deployment workflows, were preserved under the organizing workspace's ignored `local/repository-backups/iac-bootc-experiment-20261203T011641Z/`. This repository's independent `.git` was retained. No previous implementation files were copied into this fresh base.

## Historical verification

The arm64 development image `local/iac-bootc:dev` built and passed runtime checks on Apple containers on 2026-12-02. Its OCI index digest is `sha256:48ffaf897f8ad79c6d8c922625fef3c28cde6a338698e68357cd8cef077045f0`. bootc lint passed 14 checks, skipped one and emitted no warnings. This is not yet a boot-tested or vulnerability-scanned production artifact.

The subsequent base-checklist slice also built and passed runtime configuration checks as `local/iac-bootc:base-checklist` (arm64 OCI index `sha256:5216b4a6c17adf690b605903f77572a4e3056d8a816c202df538056b2a6db2fa`). Its explicit default firewall, private runtime directory creation and existing base checks pass; booted networking and privilege-boundary validation remain outstanding.

