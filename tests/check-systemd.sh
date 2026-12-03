#!/usr/bin/env bash
# Run only in a disposable systemd VM/container seeded with the mock bundle.
set -euo pipefail
[[ "${IAC_DISPOSABLE_TEST:-}" == 1 && "$EUID" == 0 && -d /run/systemd/system ]] || {
  echo 'Requires an explicitly disposable root systemd test environment.' >&2
  exit 2
}
python3 - <<'PY'
import json
from pathlib import Path
state = json.loads(Path('/var/lib/iac/identity.json').read_text())
assert state['state'] == 'ready'
assert state['identities'] == {'break_glass': 'iac-test-admin', 'deployment': 'iac-test-deploy'}
policy = json.loads(Path('/usr/share/iac/deployment-policy.json').read_text())
assert policy['enabled'] is False
assert 'DISPOSABLE-IAC-TEST' in Path('/home/iac-test-deploy/.ssh/authorized_keys').read_text()
PY
[[ "$(systemctl show iac-bootstrap.service -p ExecMainStatus --value)" == 0 ]]
[[ -n "$(systemctl show iac-bootstrap.service -p InvocationID --value)" ]]
runuser -u iac-test-deploy -- systemctl --no-ask-password --no-block start iac-deploy.service
for operation in 'stop iac-deploy.service' 'restart iac-deploy.service' 'start sshd.service'; do
  read -r verb unit <<< "$operation"
  if result=$(runuser -u iac-test-deploy -- systemctl --no-ask-password --no-block "$verb" "$unit" 2>&1); then
    echo 'Unexpected system-unit management authority.' >&2
    exit 1
  fi
  [[ "$result" == *'Access denied'* ]]
done
if runuser -u iac-test-deploy -- pkexec --disable-internal-agent /usr/bin/true 2>/dev/null; then
  echo 'Unexpected privileged exec authority.' >&2
  exit 1
fi
if runuser -u iac-test-deploy -- sudo -n /usr/bin/true 2>/dev/null; then
  echo 'Unexpected sudo authority.' >&2
  exit 1
fi
for _ in {1..20}; do
  [[ "$(systemctl show iac-deploy.service -p ActiveState --value)" == failed ]] && break
  sleep 0.2
done
[[ "$(systemctl show iac-deploy.service -p ExecMainStatus --value)" == 1 ]]
journal=$(journalctl -u iac-deploy.service -n 10 --no-pager)
[[ "$journal" == *'Deployment disabled until a host-role policy is installed'* ]]
printf '%s\n' 'Real systemd bootstrap and exact-unit polkit authorization checks passed; deployment failed closed as intended.'
