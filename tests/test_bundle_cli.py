"""Validate the setup tools with disposable keys, never production material."""
import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('mock_bundle', REPO / 'scripts/mock-bundle.py')
mock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mock)


class BundleSetupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.fixture = self.root / 'fixture'
        mock.create(self.fixture)

    def invoke(self, *extra):
        return subprocess.run([sys.executable, '-B', str(REPO / 'scripts/validate-bundle.py'), str(self.fixture / 'oracle-bundle.json'), *map(str, extra)], capture_output=True, text=True)

    def test_host_export_has_no_controller_private_key(self):
        output = self.root / 'host.json'
        result = self.invoke('--host-output', output)
        self.assertEqual(result.returncode, 0, result.stderr)
        envelope = json.loads((self.fixture / 'oracle-bundle.json').read_text())
        self.assertEqual(json.loads(output.read_text()), envelope['host'])
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        self.assertNotIn('PRIVATE KEY', output.read_text())
        self.assertNotIn('PRIVATE KEY', result.stdout + result.stderr)

    def test_wrong_controller_key_is_rejected_without_export(self):
        path = self.fixture / 'oracle-bundle.json'
        envelope = json.loads(path.read_text())
        envelope['controller']['deployment_ssh_private_key'] = (self.fixture / 'breakglass_ed25519').read_text()
        path.write_text(json.dumps(envelope))
        output = self.root / 'host.json'
        result = self.invoke('--host-output', output)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(output.exists())
        self.assertNotIn('PRIVATE KEY', result.stdout + result.stderr)

    def test_fixture_generation_refuses_to_overwrite_keys(self):
        original = (self.fixture / 'deployment_ed25519').read_bytes()
        with self.assertRaises(FileExistsError):
            mock.create(self.fixture)
        self.assertEqual((self.fixture / 'deployment_ed25519').read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
