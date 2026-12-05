#!/usr/bin/env bash
# Runs inside the built image. Boot, upgrade and rollback require a separate VM.
set -euo pipefail
rpm -q bootc podman openssh-server sudo firewalld polkit shadow-utils python3 python3-libselinux alloy nftables oci-cli
command -v bootc podman python3 sshd firewall-offline-cmd alloy crowdsec-firewall-bouncer oci >/dev/null
alloy --version
crowdsec-firewall-bouncer -version
oci --version
# Preserve Fedora's composefs-backed read-only root setup.
python3 - <<'PY'
import configparser
from pathlib import Path
import xml.etree.ElementTree as ET
config = configparser.ConfigParser()
config.read('/usr/lib/ostree/prepare-root.conf')
assert config.getboolean('composefs', 'enabled'), 'composefs must be enabled'
assert config.getboolean('sysroot', 'readonly'), 'sysroot must be read-only'
assert Path('/usr/lib/systemd/system-generators/podman-system-generator').exists(), 'Quadlet generator missing'
zone = ET.parse('/usr/lib/firewalld/zones/iac-host.xml').getroot()
assert zone.tag == 'zone' and zone.get('target') == 'default'
assert [node.get('name') for node in zone.findall('service')] == ['ssh']
assert all(node.tag in {'short', 'description', 'service'} for node in zone), 'Unexpected base ingress rules'

PY
# Exercise runtime directory creation in the disposable test/container only.
systemd-tmpfiles --create /usr/lib/tmpfiles.d/iac.conf
python3 - <<'PYTEST'
from pathlib import Path
import stat
for name in ['iac', 'iac/credentials', 'iac/releases', 'iac/bootstrap']:
    path = Path('/var/lib') / name
    info = path.stat()
    assert path.is_dir() and stat.S_IMODE(info.st_mode) == 0o700
    assert info.st_uid == 0 and info.st_gid == 0
PYTEST
# Host identity is generated at first boot; use a disposable key to validate
# sshd configuration without putting a shared host private key in the image.
check_keys=$(mktemp -d)
trap 'rm -rf "$check_keys"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$check_keys/host_key"
sshd -T -h "$check_keys/host_key" | awk '
  tolower($1) == "passwordauthentication" { password = $2 }
  tolower($1) == "kbdinteractiveauthentication" { interactive = $2 }
  tolower($1) == "permitrootlogin" { root = $2 }
  tolower($1) == "authenticationmethods" { methods = $2 }
  END { exit !(password == "no" && interactive == "no" && methods == "publickey" && (root == "without-password" || root == "prohibit-password")) }
'
rm -rf "$check_keys"
[[ "$(systemctl is-enabled bootc-fetch-apply-updates.timer)" == masked ]]
systemctl is-enabled sshd.service firewalld.service iac-bootstrap.service
[[ "$(systemctl is-enabled iac-deploy.service 2>/dev/null)" == static ]]
[[ "$(firewall-offline-cmd --get-default-zone)" == iac-host ]]
firewall-offline-cmd --check-config
bootc container lint
systemd-analyze verify --man=no /usr/lib/systemd/system/iac-bootstrap.service /usr/lib/systemd/system/iac-deploy.service /usr/lib/systemd/system/crowdsec-firewall-bouncer.service
printf '%s\n' 'Image configuration checks passed; VM boot validation remains required.'
