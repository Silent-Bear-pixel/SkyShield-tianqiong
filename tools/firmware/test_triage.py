import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import triage


class TriageTests(unittest.TestCase):
    def test_recursive_candidates_paging_and_private_symlink_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            sample = work / 'upload.bin'
            sample.write_bytes(b'packed')
            tree = work / 'rootfs'
            (tree / '.private').mkdir(parents=True)
            (tree / '.private' / 'skip.json').write_text('{"appSecret":"private-cache"}')
            (tree / 'escape').symlink_to(sample)
            for i in range(45):
                (tree / f'config{i}.json').write_text('{"appSecret":"fixture-app-secret","client_secret":"fixture-client-secret"}')
            (tree / 'key.pem').write_text('-----BEGIN PRIVATE KEY-----\nfixture')
            rows = []
            offset = 0
            while True:
                page = triage.scan(tree, work, sample, offset)
                rows.extend(page['items'])
                self.assertLessEqual(len(page['items']), 40)
                if not page['hasMore']:
                    break
                self.assertGreater(page['nextOffset'], offset)
                offset = page['nextOffset']
            self.assertEqual(page['counts']['files'], 46)
            self.assertEqual(page['counts']['components'], 45)
            self.assertEqual(page['counts']['candidates'], 91)
            self.assertEqual(len(rows), 136)
            self.assertEqual(len({row['id'] for row in rows}), len(rows))
            self.assertTrue(any('fixture-app-secret' in row.get('excerpt', '') for row in rows))
            # A new artifact invalidates the inventory cache.
            (tree / 'extra.conf').write_text('password=fixture-password')
            self.assertEqual(triage.scan(tree, work, sample, 0)['counts']['files'], 47)

    def test_chunk_boundary_keeps_full_value_and_exact_offset_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'binary'
            prefix = b'x' * 60 + b'\x00'
            path.write_bytes(prefix + b'"accessToken":"synthetic-only-value"\x00')
            with patch.object(triage, 'CHUNK', 64), patch.object(triage, 'OVERLAP', 64):
                rows = list(triage.candidates(path))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['offset'], len(prefix))
            self.assertIn('synthetic-only-value', rows[0]['excerpt'])

    def test_scan_raw_firmware_without_filesystem(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            sample = work / 'raw.bin'
            sample.write_bytes(b'\x00\x01{"appSecret":"fixture-only"}\x00')
            page = triage.scan(sample, work, sample, 0)
            self.assertEqual(page['counts']['candidates'], 1)
            self.assertEqual(page['items'][0]['path'], 'firmware')
            self.assertIn('not verified vulnerabilities', page['scope'])

    def test_protocol_clues_cross_chunks_and_group_repeated_literals(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            sample = work / 'raw.bin'
            sample.write_bytes(b'\x00' * 61 + b'Content-Length\x00ieee80211_rx\x00wlan_rx_data\x00memcpy\x00'
                               + b'Content-Length\x00' * 20 + b'HTTP/1.1\x00')
            with patch.object(triage, 'CHUNK', 64), patch.object(triage, 'OVERLAP', 64):
                rows = list(triage.candidates(sample))
            self.assertEqual({r['category'] for r in rows}, {'wifi_input', 'http_input', 'memory_sink'})
            content_length = [r for r in rows if r['query'] == 'Content-Length']
            self.assertEqual(len(content_length), 1)
            self.assertEqual(content_length[0]['offset'], 61)
            self.assertTrue(all(r['kind'] == 'candidate' and 'severity' not in r for r in rows))
            self.assertTrue(any(r['query'] == 'wlan_rx_data' for r in rows))

    def test_prepared_raw_model_and_scanner_upgrade_invalidate_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            sample = work / 'raw.bin'
            sample.write_bytes(b'\x00Content-Length\x00')
            with patch.object(triage, 'MEMORY_PATTERNS', ()):
                self.assertEqual(triage.scan(sample, work, sample, 0)['counts']['candidates'], 0)
            with patch.object(triage, 'SCANNER_VERSION', triage.SCANNER_VERSION + 1):
                page = triage.scan(sample, work, sample, 0)
                self.assertEqual(page['items'][0]['artifactKind'], 'unknown')
                prepared = triage.scan(sample, work, sample, 0, prepared=True)
                self.assertEqual(prepared['counts']['components'], 1)
                self.assertEqual(prepared['items'][1]['artifactKind'], 'binary')
