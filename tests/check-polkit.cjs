// Exercise the shipped rule itself; live D-Bus authorization still needs a VM.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
let rule;
vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), {
  polkit: { Result: {YES: 'yes', NO: 'no', NOT_HANDLED: 'unhandled'}, addRule: callback => { rule = callback; } }
});
function check(id, unit, verb, member = true) {
  return rule({id, lookup: key => ({unit, verb})[key]}, {isInGroup: group => member && group === 'iac-deploy'});
}
assert.equal(check('org.freedesktop.systemd1.manage-units', 'iac-deploy.service', 'start'), 'yes');
for (const verb of ['stop', 'restart', 'reload', 'kill', 'set-property']) {
  assert.equal(check('org.freedesktop.systemd1.manage-units', 'iac-deploy.service', verb), 'no');
}
for (const unit of ['iac-bootstrap.service', 'sshd.service', 'iac-deploy@root.service', 'reboot.target']) {
  assert.equal(check('org.freedesktop.systemd1.manage-units', unit, 'start'), 'no');
}
for (const id of ['org.freedesktop.systemd1.manage-unit-files', 'org.freedesktop.systemd1.set-environment', 'org.freedesktop.policykit.exec', 'org.freedesktop.login1.reboot']) {
  assert.equal(check(id, 'iac-deploy.service', 'start'), 'no');
}
assert.equal(check('org.freedesktop.systemd1.manage-units', 'iac-deploy.service', 'start', false), 'unhandled');
console.log('Polkit rule contract checks passed.');
