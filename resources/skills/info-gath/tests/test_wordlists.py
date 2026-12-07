"""Portable dictionaries and DNS enumeration, without external requests."""
from __future__ import annotations
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import recon_wordlists
from recon_pipeline import Pipeline


class DictionaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_source_defaults_follow_moved_project(self):
        resources = Path(__file__).resolve().parents[3]
        moved = self.root / 'project moved' / 'resources'
        (moved / 'skills/info-gath/scripts').mkdir(parents=True)
        shutil.copytree(resources / 'wordlists', moved / 'wordlists')
        with patch.object(recon_wordlists, '__file__', str(moved / 'skills/info-gath/scripts/recon_wordlists.py')):
            for purpose in ('subdomain', 'resolver', 'directory'):
                self.assertTrue(recon_wordlists.dictionary_path(purpose).is_relative_to(moved))

    def test_explicit_selection_never_silently_falls_back(self):
        custom = self.root / 'custom words.txt'
        custom.write_text('one\ntwo\n')
        with patch.dict(os.environ, RECON_DNS_WORDLIST=str(custom)):
            self.assertEqual(recon_wordlists.dictionary_path('subdomain'), custom)
            custom.unlink()
            with self.assertRaises(FileNotFoundError):
                recon_wordlists.dictionary_path('subdomain')

    def test_prepared_session_selection(self):
        custom = self.root / 'custom.txt'
        custom.write_text('chosen\n')
        (self.root / '.wordlists').mkdir()
        (self.root / '.wordlists/subdomain.json').write_text(json.dumps({'path': str(custom)}))
        with patch.object(Path, 'cwd', return_value=self.root):
            self.assertEqual(recon_wordlists.dictionary_path('subdomain'), custom)

    def test_dnsx_brute_uses_selected_files_and_filters_scope(self):
        words = self.root / 'uploaded.txt'; words.write_text('www\napp\n')
        resolvers = self.root / 'resolver.txt'; resolvers.write_text('127.0.0.1\n')
        pipeline = Pipeline.__new__(Pipeline)
        pipeline.out = self.root
        pipeline.t = {'target': 'example.test'}
        pipeline.m = {'coverage': {}}
        calls = []
        def command(name, argv):
            calls.append(argv)
            Path(argv[argv.index('-o') + 1]).parent.mkdir(parents=True, exist_ok=True)
            records = [{'host': h, 'a': ['192.0.2.1']} for h in ('www.example.test', 'other.test')] if name == 'dns-brute' else []
            Path(argv[argv.index('-o') + 1]).write_text('\n'.join(map(json.dumps, records)))
            return True
        with patch.dict(os.environ, RECON_DNS_WORDLIST=str(words), RECON_RESOLVERS=str(resolvers)), \
             patch.object(pipeline, 'available', side_effect=lambda name, *args: name == 'dnsx'), \
             patch.object(pipeline, 'command', side_effect=command):
            self.assertEqual(pipeline.brute()['status'], 'success')
        self.assertEqual(calls[0][0], 'dnsx')
        self.assertEqual(calls[0][calls[0].index('-w')+1], words)
        self.assertEqual(calls[0][calls[0].index('-r')+1], resolvers)
        self.assertEqual(calls[1][0], 'dnsx')
        self.assertIn('-l', calls[1])
        self.assertEqual((self.root / '01-subdomains.txt').read_text().strip(), 'www.example.test')


@unittest.skipUnless(os.getenv('RECON_TEST_DNSX'), 'set RECON_TEST_DNSX to test the packaged binary against loopback DNS')
class NativeDNSXTests(unittest.TestCase):
    def test_uploaded_dictionary_and_wildcard_filter_with_real_dnsx(self):
        binary = os.environ['RECON_TEST_DNSX']
        seen, output = [], []
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                packet, sock = self.request
                offset, labels = 12, []
                while packet[offset]:
                    size = packet[offset]; offset += 1
                    labels.append(packet[offset:offset+size].decode('ascii')); offset += size
                offset += 1
                qtype, qclass = struct.unpack('!HH', packet[offset:offset+4])
                end = offset + 4; host = '.'.join(labels)
                seen.append((host, qtype))
                answer = b''
                exists = host == 'chosen.example.test' or host.endswith('.wild.test')
                if exists and qtype == 1:
                    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('192.0.2.10')
                flags = 0x8180 if exists else 0x8183
                reply = packet[:2] + struct.pack('!HHHHH', flags, 1, bool(answer), 0, 0) + packet[12:end] + answer
                sock.sendto(reply, self.client_address)
        with socketserver.UDPServer(('127.0.0.1', 0), Handler) as server, tempfile.TemporaryDirectory() as tmp:
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            try:
                root = Path(tmp)
                words = root / 'uploaded.txt'; words.write_text('chosen\nmissing\n')
                resolver = root / 'resolvers.txt'; resolver.write_text(f'127.0.0.1:{server.server_address[1]}\n')
                for domain, expected in [('example.test', ['chosen.example.test']), ('wild.test', [])]:
                    out = root / domain; (out / 'raw').mkdir(parents=True)
                    pipeline = Pipeline.__new__(Pipeline)
                    pipeline.out, pipeline.t, pipeline.m = out, {'target': domain}, {'coverage': {}}
                    def command(name, argv):
                        result = subprocess.run([binary, *map(str, argv[1:])], cwd=root, capture_output=True, text=True, timeout=25)
                        output.append((result.stdout, result.stderr))
                        self.assertEqual(result.returncode, 0, result.stderr)
                        return True
                    with patch.dict(os.environ, RECON_DNS_WORDLIST=str(words), RECON_RESOLVERS=str(resolver)), \
                         patch.object(pipeline, 'available', side_effect=lambda name, *args: name == 'dnsx'), \
                         patch.object(pipeline, 'command', side_effect=command):
                        self.assertEqual(pipeline.brute()['status'], 'success')
                    self.assertEqual((out / '01-subdomains.txt').read_text().splitlines(), expected, str((seen, output)))
            finally:
                server.shutdown(); thread.join(timeout=2)


if __name__ == '__main__':
    unittest.main()
