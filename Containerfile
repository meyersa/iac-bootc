# Pin the Fedora 46 development index. Dependabot checks this base reference weekly.
FROM quay.io/fedora/fedora-bootc:46@sha256:baaaae7ee6c12cbc1a368b33298df66e57cc8d38bdf0267ac0683040bd35b119 AS base

# Universal host packages and checksum-verified host agents.
COPY rootfs/usr/lib/sysusers.d/iac-alloy.conf /usr/lib/sysusers.d/
COPY scripts/install-host-agents.sh /tmp/iac-install-host-agents.sh
RUN systemd-sysusers /usr/lib/sysusers.d/iac-alloy.conf \
    && bash /tmp/iac-install-host-agents.sh podman openssh-server sudo firewalld polkit shadow-utils \
        python3 python3-libselinux nftables oci-cli \
    && rm -f /tmp/iac-install-host-agents.sh \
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
