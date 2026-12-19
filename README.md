# Reusable Fedora bootc base

A Fedora bootc foundation for multiple hosts. This repository owns shared host packages, access policy, and runtime defaults. Host-specific workloads and settings live in derived images such as `iac-oracle`.

## Quickstart

On Fedora, use Podman from this repository:

```bash
podman build --target test --tag localhost/iac-bootc:test .
podman build --target runtime --tag localhost/iac-bootc:dev .
```

On macOS, use Apple containers:

```sh
container build --target test --tag local/iac-bootc:test --file Containerfile .
container build --target runtime --tag local/iac-bootc:dev --file Containerfile .
container run --rm --network=none \
  --mount type=bind,source="$PWD/scripts",target=/checks,readonly \
  local/iac-bootc:dev bash /checks/check-image.sh
```

The test target exercises the base image. Boot validation runs separately in a VM.

- [Image contents, root filesystem behavior, and CI](docs/image.md)
- [Bootstrap inputs, mock bundle, and unit authorization](docs/bootstrap.md)
