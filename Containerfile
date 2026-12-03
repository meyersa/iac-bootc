# Fedora 45 multi-architecture index, verified against Quay on 2026-12-02.
FROM quay.io/fedora/fedora-bootc:45@sha256:8837717a65f1f0e9f7ed5ae930e0ac1d150b481813637a82684277061947521f AS base

# Ansible's Python/SELinux bindings and the universal container-host prerequisites.
RUN dnf -y install podman openssh-server sudo firewalld polkit shadow-utils python3 python3-libselinux \
    && dnf clean all \
    && rm -rf /run/dnf /var/cache/libdnf5 /var/lib/dnf/repos \
    && rm -f /var/log/dnf5.log /var/cache/ldconfig/aux-cache
COPY rootfs/ /

# Image updates are applied by Actions/Ansible, not a competing host timer.
RUN systemd-sysusers /usr/lib/sysusers.d/iac.conf \
    && systemctl mask bootc-fetch-apply-updates.timer \
    && systemctl enable sshd.service firewalld.service iac-bootstrap.service \
    && firewall-offline-cmd --set-default-zone=iac-host \
    && firewall-offline-cmd --check-config

FROM base AS test
COPY scripts/check-image.sh /usr/libexec/iac-check-image
COPY tests/ /usr/libexec/iac-tests/tests/
COPY ["scripts/mock-bundle.py", "scripts/validate-bundle.py", "/usr/libexec/iac-tests/scripts/"]
COPY rootfs/usr/libexec/iac/host-service.py /usr/libexec/iac-tests/rootfs/usr/libexec/iac/host-service.py
RUN bash /usr/libexec/iac-check-image \
    && IAC_TEST_IMAGE_ROOT=/ python3 -B -m unittest discover -s /usr/libexec/iac-tests/tests -p 'test_*.py' \
    && IAC_DISPOSABLE_TEST=1 bash /usr/libexec/iac-tests/tests/check-bootstrap.sh \
    && rm -rf /usr/libexec/iac-tests /usr/libexec/iac-check-image

# A distinct runtime target, checked separately by CI before it is published.
FROM base AS runtime
RUN bootc container lint
