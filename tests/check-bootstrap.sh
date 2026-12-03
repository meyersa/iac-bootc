#!/usr/bin/env bash
# Creates test accounts ONLY in a disposable root container/build stage.
set -euo pipefail
[[ "${IAC_DISPOSABLE_TEST:-}" == 1 && "$EUID" == 0 ]] || {
  echo 'This check requires an explicitly disposable root test environment.' >&2
  exit 2
}
[[ ! -e /var/lib/iac/identity.json && ! -e /var/lib/iac/bootstrap.complete ]]
for account in iac-test-admin iac-test-deploy; do
  if getent passwd "$account" >/dev/null; then
    echo 'Refusing to change an existing test account.' >&2
    exit 2
  fi
done
mock_workspace=$(mktemp -d)
trap 'rm -rf "$mock_workspace"' EXIT
python3 /usr/libexec/iac-tests/scripts/mock-bundle.py --output "$mock_workspace/bundle"
install -m 0600 "$mock_workspace/bundle/host-bundle.json" /var/lib/iac/bootstrap/bundle.json
/usr/bin/python3 -I /usr/libexec/iac/host-service.py bootstrap
[[ -f /var/lib/iac/bootstrap.complete ]]
[[ "$(id -u iac-test-admin)" != "$(id -u iac-test-deploy)" ]]
[[ " $(id -nG iac-test-deploy) " == *' iac-deploy '* ]]
[[ " $(id -nG iac-test-deploy) " != *' wheel '* ]]
[[ " $(id -nG iac-test-admin) " == *' wheel '* ]]
runuser -u iac-test-admin -- sudo -n /usr/bin/true
if runuser -u iac-test-deploy -- sudo -n /usr/bin/true 2>/dev/null; then
  echo 'Deployment account unexpectedly has root sudo.' >&2
  exit 1
fi
if runuser -u iac-test-deploy -- /usr/bin/python3 -I /usr/libexec/iac/host-service.py deploy 2>/dev/null; then
  echo 'Deployment account unexpectedly ran the root entry point.' >&2
  exit 1
fi
if /usr/bin/python3 -I /usr/libexec/iac/host-service.py deploy 2>/dev/null; then
  echo 'Generic base unexpectedly permitted image deployment.' >&2
  exit 1
fi
python3 - <<'PY'
from pathlib import Path
import json
import pwd
import stat
for name in ['iac-test-admin', 'iac-test-deploy']:
    identity = pwd.getpwnam(name)
    keys = Path(identity.pw_dir) / '.ssh/authorized_keys'
    assert keys.stat().st_uid == identity.pw_uid
    assert stat.S_IMODE(keys.stat().st_mode) == 0o600
    assert stat.S_IMODE(keys.parent.stat().st_mode) == 0o700
    text = keys.read_text()
    assert 'PRIVATE KEY' not in text
    if name.endswith('deploy'):
        assert text.startswith('restrict ssh-ed25519 ')
state = json.loads(Path('/var/lib/iac/identity.json').read_text())
assert state['state'] == 'ready'
PY
# Verify the effective Match Group policy with a disposable key, no shared host key.
sshd -T -h "$mock_workspace/bundle/deployment_ed25519" \
  -C user=iac-test-deploy,host=localhost,addr=127.0.0.1 | awk '
    tolower($1) == "disableforwarding" { forwarding = $2 }
    tolower($1) == "permittty" { tty = $2 }
    END { exit !(forwarding == "yes" && tty == "no") }
  '
# Remove generated fixture values before the build layer is committed.
rm -f /var/lib/iac/bootstrap/bundle.json /var/lib/iac/bootstrap.complete /var/lib/iac/identity.json /var/lib/iac/operation.lock
userdel --remove iac-test-deploy
userdel --remove iac-test-admin
rm -f /etc/sudoers.d/90-iac-breakglass
printf '%s\n' 'Bootstrap identity and privilege checks passed in disposable test environment.'
