#!/usr/bin/env python3
"""Create disposable TEST ONLY SSH identities and a representative Oracle bundle."""
import argparse
import json
import os
from pathlib import Path
import subprocess


def write_private(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def create(output):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    keys = {}
    for role in ['breakglass', 'deployment']:
        path = output / (role + '_ed25519')
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'DISPOSABLE-IAC-TEST-' + role, '-f', str(path)], check=True)
        keys[role] = path.with_suffix('.pub').read_text().strip()
    host = {
        'schema_version': 1,
        'identity': {
            'break_glass': {'username': 'iac-test-admin', 'authorized_keys': [keys['breakglass']]},
            'deployment': {'username': 'iac-test-deploy', 'authorized_keys': [keys['deployment']]},
        },
    }
    bundle = {
        'schema_version': 1,
        'host': host,
        'controller': {'deployment_ssh_private_key': (output / 'deployment_ed25519').read_text()},
    }
    write_private(output / 'oracle-bundle.json', bundle)
    write_private(output / 'host-bundle.json', host)
    return host


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parent.parent / 'local/mock-bootstrap')
    args = parser.parse_args()
    create(args.output)
    print('Disposable test bundle and key files created in the requested directory; never use them in production.')
