#!/usr/bin/env python3
"""Validate an Oracle bootstrap envelope without applying anything to the host."""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('host_service', REPO / 'rootfs/usr/libexec/iac/host-service.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('--host-output', type=Path, help='write host-only JSON to a new mode-0600 file')
    args = parser.parse_args()
    try:
        envelope = host.read_json(args.bundle, os.getuid(), private=True)
        host.fields(envelope, ['schema_version', 'host', 'controller'], 'Invalid Oracle bundle envelope')
        host.require(type(envelope['schema_version']) is int and envelope['schema_version'] == 1, 'Unsupported Oracle envelope version')
        host.validate_bundle(envelope['host'])
        for identity in envelope['host']['identity'].values():
            host.check_public_keys(identity['authorized_keys'])
        host.fields(envelope['controller'], ['deployment_ssh_private_key'], 'Invalid controller fields')
        private = envelope['controller']['deployment_ssh_private_key']
        host.require(isinstance(private, str) and private, 'Missing controller private key')
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / 'deployment_key'
            fd = os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w') as stream:
                stream.write(private)
            public = host.run(['/usr/bin/ssh-keygen', '-y', '-P', '', '-f', str(key)]).decode().split()
        expected = {base64.b64decode(value.split()[1]) for value in envelope['host']['identity']['deployment']['authorized_keys']}
        host.require(len(public) >= 2 and base64.b64decode(public[1]) in expected, 'Controller private key does not match a deployment public key')
        if args.host_output:
            fd = os.open(args.host_output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w') as stream:
                json.dump(envelope['host'], stream, indent=2)
                stream.write('\n')
        print('Bootstrap envelope, public keys and controller key pair validated; no host configuration applied.')
        return 0
    except (host.Invalid, OSError, KeyError, TypeError, ValueError) as exc:
        print(str(exc) if isinstance(exc, host.Invalid) else 'Bundle validation failed; check the contract and private-file permissions', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
