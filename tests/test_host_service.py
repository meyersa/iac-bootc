"""Pure validation/worker tests. Privileged commands are mocked; no host changes."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
IMAGE = Path(os.environ.get('IAC_TEST_IMAGE_ROOT', str(REPO / 'rootfs')))
spec = importlib.util.spec_from_file_location('host_service', IMAGE / 'usr/libexec/iac/host-service.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


def public_key(seed=b'x'):
    algorithm = b'ssh-ed25519'
    payload = struct.pack('>I', len(algorithm)) + algorithm + struct.pack('>I', 32) + seed * 32
    return 'ssh-ed25519 ' + base64.b64encode(payload).decode() + ' TEST-ONLY'


def bundle():
    return {'schema_version': 1, 'identity': {
        'break_glass': {'username': 'test-admin', 'authorized_keys': [public_key()]},
        'deployment': {'username': 'test-deploy', 'authorized_keys': [public_key(b'y')]},
    }}


def policy():
    return {'schema_version': 1, 'enabled': True, 'image_repository': 'ghcr.io/test/host', 'allow_apply': False}


def request():
    return {'schema_version': 1, 'request_id': '00000000-0000-4000-8000-000000000001', 'operation': 'stage', 'image': 'ghcr.io/test/host@sha256:' + 'a' * 64}


class ContractTests(unittest.TestCase):
    def test_host_bundle_validates(self):
        self.assertEqual(host.validate_bundle(bundle()), bundle())

    def test_key_reuse_cannot_turn_the_deployment_key_into_breakglass(self):
        value = bundle()
        value['identity']['deployment']['authorized_keys'] = [public_key().replace('TEST-ONLY', 'different-comment')]
        with self.assertRaises(host.Invalid):
            host.validate_bundle(value)

    def test_controller_private_key_not_accepted_on_host(self):
        value = bundle()
        value['controller'] = {'deployment_ssh_private_key': 'NEVER-HOST'}
        with self.assertRaises(host.Invalid):
            host.validate_bundle(value)

    def test_identity_cannot_be_root_or_shared(self):
        for name in ['root', 'test-admin', '../root', 'name;id']:
            value = bundle()
            value['identity']['deployment']['username'] = name
            with self.subTest(name=name), self.assertRaises(host.Invalid):
                host.validate_bundle(value)

    def test_authorized_key_options_and_injected_lines_rejected(self):
        for value in ['command="id" ' + public_key(), public_key() + '\n' + public_key(), 'REPLACE_ME', '-----BEGIN OPENSSH PRIVATE KEY-----']:
            data = bundle()
            data['identity']['deployment']['authorized_keys'] = [value]
            with self.subTest(value=value[:10]), self.assertRaises(host.Invalid):
                host.validate_bundle(data)

    def test_disabled_base_policy_rejects(self):
        with self.assertRaises(host.Invalid):
            host.validate_policy(json.loads((IMAGE / 'usr/share/iac/deployment-policy.json').read_text()))

    def test_digest_and_repository_are_enforced(self):
        for image in ['ghcr.io/test/host:latest', 'ghcr.io/other/host@sha256:' + 'a' * 64, 'ghcr.io/test/host@sha256:' + 'A' * 64, request()['image'] + ';id']:
            value = request()
            value['image'] = image
            with self.subTest(image=image), self.assertRaises(host.Invalid):
                host.validate_request(value, policy())

    def test_request_cannot_modify_identity_or_run_arbitrary_commands(self):
        for extra in ['identity', 'command', 'credentials', 'path', 'environment', 'ignore_window']:
            value = request()
            value[extra] = 'untrusted'
            with self.subTest(extra=extra), self.assertRaises(host.Invalid):
                host.validate_request(value, policy())

    def test_apply_requires_separate_host_policy(self):
        value = request()
        value['operation'] = 'apply'
        with self.assertRaises(host.Invalid):
            host.validate_request(value, policy())
        enabled = policy()
        enabled['allow_apply'] = True
        self.assertEqual(host.validate_request(value, enabled), value)

    def test_signature_policy_cannot_fall_back_to_insecure_accept(self):
        repo = policy()['image_repository']
        for value in [{}, {'default': [{'type': 'sigstoreSigned'}]}, {'transports': {'docker': {repo: [{'type': 'insecureAcceptAnything'}]}}}]:
            with self.subTest(value=value), self.assertRaises(host.Invalid):
                host.validate_signature_policy(value, repo)
        host.validate_signature_policy({'transports': {'docker': {repo: [{'type': 'sigstoreSigned'}]}}}, repo)

    def test_duplicate_json_fields_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            path.write_text('{"enabled":false,"enabled":true}')
            path.chmod(0o600)
            with self.assertRaises(host.Invalid):
                host.read_json(path, os.getuid(), private=True)

    def test_wrong_owner_oversize_and_fifo_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            path.write_text('{}')
            path.chmod(0o600)
            with self.assertRaises(host.Invalid):
                host.read_json(path, os.getuid() + 1, private=True)
            path.write_bytes(b' ' * (host.LIMIT + 1))
            with self.assertRaises(host.Invalid):
                host.read_json(path, os.getuid(), private=True)
            path.unlink()
            os.mkfifo(path, 0o600)
            with self.assertRaises(host.Invalid):
                host.read_json(path, os.getuid(), private=True)

    def test_symlinks_hardlinks_and_writable_secrets_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            source.write_text('{}')
            source.chmod(0o600)
            link = root / 'link'
            link.symlink_to(source)
            with self.assertRaises(OSError):
                host.read_json(link, os.getuid(), private=True)
            link.unlink()
            os.link(source, link)
            with self.assertRaises(host.Invalid):
                host.read_json(source, os.getuid(), private=True)
            link.unlink()
            source.chmod(0o644)
            with self.assertRaises(host.Invalid):
                host.read_json(source, os.getuid(), private=True)


class WorkerTests(unittest.TestCase):
    def execute(self, booted=True, staged=None, incoming=None, enabled=True):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        state = Path(temporary.name)
        identity = {'state': 'ready', 'identities': {'deployment': 'test-deploy'}}
        settings = policy()
        settings['enabled'] = enabled
        messages = [identity, settings, incoming or request(), {'transports': {'docker': {settings['image_repository']: [{'type': 'sigstoreSigned'}]}}}]
        status = {'status': {'booted': {'image': {'image': {'image': 'ghcr.io/test/host@sha256:' + 'b' * 64}}} if booted else None, 'staged': staged}}
        calls = []

        def invoke(argv, data=None):
            calls.append(argv)
            return json.dumps(status).encode() if argv[1] == 'status' else b''

        user = type('Account', (), {'pw_uid': 1001})()
        with patch.object(host, 'STATE', state), patch.object(host, 'read_json', side_effect=messages), patch.object(host.pwd, 'getpwnam', return_value=user), patch.object(host, 'run', side_effect=invoke):
            host.deploy()
        return calls, json.loads((state / 'deployment.json').read_text())

    def test_stage_uses_only_enforced_signature_switch(self):
        calls, record = self.execute()
        self.assertEqual(calls[-1], ['/usr/bin/bootc', 'switch', '--enforce-container-sigpolicy', '--retain', request()['image']])
        self.assertEqual(record['state'], 'completed')

    def test_unbooted_host_cannot_stage(self):
        with self.assertRaises(host.Invalid):
            self.execute(booted=False)

    def test_unrelated_staged_image_is_not_overwritten(self):
        staged = {'image': {'image': {'image': 'ghcr.io/other/host@sha256:' + 'a' * 64}}}
        with self.assertRaises(host.Invalid):
            self.execute(staged=staged)

    def test_matching_staged_image_is_allowed(self):
        staged = {'image': {'image': {'image': request()['image']}}}
        self.execute(staged=staged)

    def test_disabled_policy_does_not_call_bootc(self):
        with self.assertRaises(host.Invalid):
            self.execute(enabled=False)


if __name__ == '__main__':
    unittest.main()
