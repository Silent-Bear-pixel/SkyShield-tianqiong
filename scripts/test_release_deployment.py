"""Guard the portable release against host paths, builds and shipped secrets."""
import json
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent


class PortableReleaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = json.loads(subprocess.check_output(
            ['docker', 'compose', '--env-file', '/dev/null', '-f', str(ROOT / 'compose.release.yaml'),
             '--profile', 'tools', 'config', '--format', 'json'],
            env={**os.environ, 'SKYSHIELD_IMAGE_TAG': 'v0.1.0', 'PUBLIC_HOST': 'release.example'}))

    def test_images_are_sufficient_without_source_or_host_tools(self):
        self.assertNotIn('secrets', self.spec)
        for name, service in self.spec['services'].items():
            self.assertNotIn('build', service, name)
            self.assertTrue(service.get('image'), name)
            for mount in service.get('volumes', []):
                if mount['type'] == 'bind':
                    self.assertEqual(mount['source'], '/var/run/docker.sock', name)
                    self.assertEqual(mount['target'], '/var/run/docker.sock', name)
        for name in ('server', 'frontend', 'bootstrap', 'nginx', 'firmware-worker'):
            self.assertEqual(self.spec['services'][name]['image'], 'docker.io/solder110/skyshield-' + name + ':v0.1.0')

    def test_new_install_has_no_model_or_runtime_credentials(self):
        for name, service in self.spec['services'].items():
            for key in service.get('environment', {}):
                if any(secret in key for secret in ('API_KEY', 'JWT_SECRET', 'DB_PASSWORD', 'ENCRYPTION_KEY', 'POSTGRES_PASSWORD')):
                    self.assertTrue(key.endswith('_FILE'), (name, key))
        self.assertNotIn('ENGINE_INSTALL_DEVELOPMENT_MODE', self.spec['services']['bootstrap']['environment'])

    def test_firmware_and_init_share_persisted_named_volumes(self):
        services = self.spec['services']
        self.assertIn('init', services['postgres']['depends_on'])
        self.assertEqual(services['init']['entrypoint'], ['/usr/local/bin/skyshield-release-init'])
        volume = services['server']['environment']['SKYSHIELD_FIRMWARE_DATA_VOLUME']
        self.assertEqual(self.spec['volumes']['firmware_data']['name'], volume)
        self.assertTrue(any(m['source'] == 'firmware_data' and m['target'] == '/opt/skyshield/firmware'
                            for m in services['server']['volumes']))


if __name__ == '__main__':
    unittest.main()
