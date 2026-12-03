#!/usr/bin/python3
"""Fixed systemd service entry points. No shell evaluation or arbitrary root command."""
import base64
import binascii
import fcntl
import grp
import json
import os
from pathlib import Path
import pwd
import re
import stat
import struct
import subprocess
import sys
import tempfile
import uuid

LIMIT = 1024 * 1024
STATE = Path('/var/lib/iac')
BUNDLE = STATE / 'bootstrap/bundle.json'
REQUEST = Path('/var/spool/iac-deploy/request.json')
POLICY = Path('/usr/share/iac/deployment-policy.json')
SIGNATURE_POLICY = Path('/etc/containers/policy.json')
ENV = {'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C.UTF-8'}


class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def fields(value, expected, message):
    require(isinstance(value, dict) and set(value) == set(expected), message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON field')
        result[key] = value
    return result


def read_json(path, owner, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'Input must be a regular singly-linked file')
        require(info.st_uid == owner, 'Unexpected input owner')
        require(not info.st_mode & (0o077 if private else 0o022), 'Unsafe input permissions')
        require(info.st_size <= LIMIT, 'Input exceeds size limit')
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, 'Input exceeds size limit')
    try:
        return json.loads(data, object_pairs_hook=unique_object)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise Invalid('Invalid JSON input') from exc


def validate_bundle(bundle):
    fields(bundle, ['schema_version', 'identity'], 'Expected host-only bootstrap bundle')
    require(type(bundle['schema_version']) is int and bundle['schema_version'] == 1, 'Unsupported bundle version')
    fields(bundle['identity'], ['break_glass', 'deployment'], 'Expected two identity roles')
    names = []
    role_keys = []
    for role in ['break_glass', 'deployment']:
        identity = bundle['identity'][role]
        fields(identity, ['username', 'authorized_keys'], 'Invalid identity fields')
        name, keys = identity['username'], identity['authorized_keys']
        require(isinstance(name, str) and re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}', name), 'Invalid account name')
        require(name not in {'root', 'nobody', 'alloy', 'polkitd', 'crowdsec', 'iac-deploy'}, 'Reserved account name')
        require(isinstance(keys, list) and 1 <= len(keys) <= 8 and all(isinstance(key, str) for key in keys) and len(set(keys)) == len(keys), 'Invalid public key list')
        decoded_keys = set()
        for key in keys:
            require(isinstance(key, str) and len(key) <= 16384 and not any(c in key for c in '\r\n\0'), 'Invalid public key line')
            parts = key.split()
            require(len(parts) >= 2 and parts[0] in {'ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'}, 'Only bare public keys are accepted')
            try:
                raw = base64.b64decode(parts[1], validate=True)
                size = struct.unpack('>I', raw[:4])[0]
                require(raw[4:4 + size].decode('ascii') == parts[0] and len(raw) > 4 + size, 'Malformed public key')
                decoded_keys.add(raw)
            except (ValueError, binascii.Error, struct.error, UnicodeError) as exc:
                raise Invalid('Malformed public key') from exc
        names.append(name)
        role_keys.append(decoded_keys)
    require(not role_keys[0].intersection(role_keys[1]), 'Break-glass and deployment keys must be distinct')
    require(names[0] != names[1], 'Identity names must differ')
    return bundle


def run(argv, data=None):
    result = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV, check=False)
    require(result.returncode == 0, 'Host operation failed: ' + Path(argv[0]).name)
    return result.stdout


def atomic_write(path, data, mode=0o600):
    fd, temporary = tempfile.mkstemp(prefix='.iac-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def check_public_keys(keys):
    with tempfile.TemporaryDirectory() as temporary:
        keyfile = Path(temporary) / 'key.pub'
        for key in keys:
            keyfile.write_text(key + '\n')
            run(['/usr/bin/ssh-keygen', '-l', '-f', str(keyfile)])


def write_keys(account, keys, restricted=False):
    # Anchor both directory levels against account-controlled symlink races.
    homefd = os.open(account.pw_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            os.mkdir('.ssh', 0o700, dir_fd=homefd)
        except FileExistsError:
            pass
        sshfd = os.open('.ssh', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=homefd)
        try:
            os.fchown(sshfd, account.pw_uid, account.pw_gid)
            os.fchmod(sshfd, 0o700)
            filename = '.iac-' + uuid.uuid4().hex
            fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=sshfd)
            try:
                with os.fdopen(fd, 'wb') as stream:
                    os.fchown(stream.fileno(), account.pw_uid, account.pw_gid)
                    prefix = 'restrict ' if restricted else ''
                    stream.write(('\n'.join(prefix + key for key in keys) + '\n').encode())
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(filename, 'authorized_keys', src_dir_fd=sshfd, dst_dir_fd=sshfd)
            finally:
                try:
                    os.unlink(filename, dir_fd=sshfd)
                except FileNotFoundError:
                    pass
        finally:
            os.close(sshfd)
    finally:
        os.close(homefd)


def bootstrap():
    require(not (STATE / 'bootstrap.complete').exists(), 'Host already bootstrapped; identity changes require break-glass administration')
    bundle = validate_bundle(read_json(BUNDLE, 0, private=True))
    for identity in bundle['identity'].values():
        check_public_keys(identity['authorized_keys'])
    identities = {role: bundle['identity'][role]['username'] for role in ['break_glass', 'deployment']}
    record = STATE / 'identity.json'
    if record.exists():
        require(read_json(record, 0, private=True)['identities'] == identities, 'Bootstrap identity rename is not permitted')
    else:
        for name in identities.values():
            try:
                pwd.getpwnam(name)
            except KeyError:
                continue
            raise Invalid('Refusing to adopt an existing account during first bootstrap')
        atomic_write(record, json.dumps({'identities': identities, 'state': 'preparing'}).encode())
    try:
        grp.getgrnam('iac-deploy')
    except KeyError:
        run(['/usr/sbin/groupadd', '--system', 'iac-deploy'])
    accounts = {}
    for role, name in identities.items():
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            run(['/usr/sbin/useradd', '--create-home', '--user-group', '--home-dir', '/home/' + name, '--shell', '/bin/bash', '--no-log-init', name])
            account = pwd.getpwnam(name)
        require(account.pw_uid >= 1000 and account.pw_dir == '/home/' + name, 'Unsafe managed account')
        require(sum(user.pw_uid == account.pw_uid for user in pwd.getpwall()) == 1, 'Shared UID is not permitted')
        run(['/usr/sbin/usermod', '--lock', name])
        write_keys(account, bundle['identity'][role]['authorized_keys'], restricted=role == 'deployment')
        accounts[role] = account
    require(accounts['break_glass'].pw_uid != accounts['deployment'].pw_uid, 'Identity UIDs must differ')
    run(['/usr/sbin/usermod', '--groups', 'iac-deploy', identities['deployment']])
    run(['/usr/sbin/usermod', '--append', '--groups', 'wheel', identities['break_glass']])
    sudoers = Path('/etc/sudoers.d')
    sudoers.mkdir(mode=0o750, exist_ok=True)
    candidate = sudoers / '.iac-breakglass.pending'
    try:
        atomic_write(candidate, (identities['break_glass'] + ' ALL=(ALL:ALL) NOPASSWD: ALL\n').encode(), 0o440)
        run(['/usr/sbin/visudo', '-cf', str(candidate)])
        os.replace(candidate, sudoers / '90-iac-breakglass')
    finally:
        candidate.unlink(missing_ok=True)
    atomic_write(record, json.dumps({'identities': identities, 'state': 'ready'}).encode())
    atomic_write(STATE / 'bootstrap.complete', b'1\n')


def validate_policy(policy):
    fields(policy, ['schema_version', 'enabled', 'image_repository', 'allow_apply'], 'Invalid deployment policy')
    require(type(policy['schema_version']) is int and policy['schema_version'] == 1, 'Unsupported policy version')
    require(type(policy['enabled']) is bool and policy['enabled'], 'Deployment disabled until a host-role policy is installed')
    require(type(policy['allow_apply']) is bool, 'Invalid activation policy')
    repo = policy['image_repository']
    require(isinstance(repo, str) and re.fullmatch(r'ghcr\.io/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*', repo), 'Invalid allowed image repository')
    return policy


def validate_request(request, policy):
    fields(request, ['schema_version', 'request_id', 'operation', 'image'], 'Invalid deployment request fields')
    require(type(request['schema_version']) is int and request['schema_version'] == 1, 'Unsupported request version')
    try:
        require(isinstance(request['request_id'], str) and str(uuid.UUID(request['request_id'])) == request['request_id'], 'Invalid request ID')
    except (ValueError, AttributeError) as exc:
        raise Invalid('Invalid request ID') from exc
    require(request['operation'] in ['stage', 'apply'], 'Unsupported deployment operation')
    require(request['operation'] != 'apply' or policy['allow_apply'], 'Activation is not enabled by host policy')
    require(isinstance(request['image'], str) and re.fullmatch(re.escape(policy['image_repository']) + r'@sha256:[0-9a-f]{64}', request['image']), 'Image must use the allowed repository and an immutable digest')
    return request


def validate_signature_policy(policy, repository):
    try:
        rules = policy['transports']['docker'][repository]
    except (KeyError, TypeError) as exc:
        raise Invalid('Missing explicit signature policy for the allowed repository') from exc
    require(isinstance(rules, list) and rules and all(isinstance(rule, dict) and rule.get('type') in ['signedBy', 'sigstoreSigned'] for rule in rules), 'Explicit signature verification is required')


def staged_ref(deployment):
    try:
        return deployment['image']['image']['image']
    except (KeyError, TypeError) as exc:
        raise Invalid('Unrecognized bootc deployment status') from exc


def deploy():
    identity = read_json(STATE / 'identity.json', 0, private=True)
    require(identity.get('state') == 'ready', 'Identity bootstrap is incomplete')
    account = pwd.getpwnam(identity['identities']['deployment'])
    require(account.pw_uid >= 1000, 'Unsafe deployment identity')
    policy = validate_policy(read_json(POLICY, 0))
    request = validate_request(read_json(REQUEST, account.pw_uid, private=True), policy)
    validate_signature_policy(read_json(SIGNATURE_POLICY, 0), policy['image_repository'])
    previous = STATE / 'deployment.json'
    if previous.exists():
        recorded = read_json(previous, 0, private=True)
        if recorded.get('request_id') == request['request_id']:
            require(recorded.get('request') == request, 'A request ID cannot be reused for different inputs')
            require(recorded.get('state') == 'completed', 'Interrupted request requires break-glass review or a new request ID')
            return
    status = json.loads(run(['/usr/bin/bootc', 'status', '--json']))['status']
    require(status.get('booted') is not None, 'A booted bootc host is required')
    if status.get('staged') is not None:
        require(staged_ref(status['staged']) == request['image'], 'Unrelated image already staged')
    atomic_write(previous, json.dumps({'request_id': request['request_id'], 'request': request, 'state': 'starting'}).encode())
    command = ['/usr/bin/bootc', 'switch', '--enforce-container-sigpolicy', '--retain']
    if request['operation'] == 'apply':
        command.append('--apply')
    command.append(request['image'])
    run(command)
    atomic_write(previous, json.dumps({'request_id': request['request_id'], 'request': request, 'state': 'completed'}).encode())


def main():
    try:
        require(len(sys.argv) == 2 and sys.argv[1] in ['bootstrap', 'deploy'], 'Expected a fixed service operation')
        require(os.geteuid() == 0, 'Only the root systemd service may run this entry point')
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (STATE / 'operation.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            (bootstrap if sys.argv[1] == 'bootstrap' else deploy)()
        print('IAC service operation completed')
        return 0
    except (Invalid, OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        # Never dump bundle contents, command output, identities or key material.
        print(str(exc) if isinstance(exc, Invalid) else 'IAC service operation failed; inspect the configured contract', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
