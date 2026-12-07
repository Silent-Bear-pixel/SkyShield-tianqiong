import hashlib
import json
import lzma
from pathlib import Path
import struct
import tempfile
import unittest

import firmware_formats as formats


def hiflying_fixture(raw):
    # The small dictionary and known size reproduce the signatures missed
    # by Unblob/Binwalk; the fixture contains no customer firmware.
    packed = bytearray(lzma.compress(raw, format=lzma.FORMAT_ALONE,
        filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 4096, 'lc': 3, 'lp': 0, 'pb': 2}]))
    struct.pack_into('<Q', packed, 5, len(raw))
    header = bytearray(256)
    header[:16] = formats.HF_MAGIC
    struct.pack_into('<I', header, 16, len(packed))
    struct.pack_into('<I', header, 28, len(raw))
    return bytes(header + packed)


class FirmwareFormatTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.sample = self.root / 'arbitrary-name.bin'
        self.raw = b'\x01\x02\x03\x04' * 128 + b'BL602\0UART_THREAD\0HTTPD\0' * 100

    def tearDown(self):
        self.temporary.cleanup()

    def test_hiflying_small_dictionary_extracts_exact_bytes(self):
        self.sample.write_bytes(hiflying_fixture(self.raw))
        inspection = formats.probe(self.sample)
        self.assertEqual(inspection['container']['validationErrors'], [])
        self.assertEqual(inspection['compressionCandidates'][0]['dictionarySize'], 4096)
        result = formats.extract_lzma(self.sample, self.root, inspection)
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['path'].read_bytes(), self.raw)
        self.assertEqual(result['payload']['sha256'], hashlib.sha256(self.raw).hexdigest())
        self.assertTrue(result['payload']['streamEOF'])
        self.assertEqual(result['payload']['trailingBytes'], 0)

    def test_generic_embedded_stream_and_trailing_bytes_are_reported(self):
        packed = hiflying_fixture(self.raw)[256:]
        self.sample.write_bytes(b'vendor-prefix\0' + packed + b'trailer')
        result = formats.extract_lzma(self.sample, self.root, formats.probe(self.sample))
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['payload']['offset'], 14)
        self.assertEqual(result['payload']['trailingBytes'], 7)
        self.assertEqual(result['path'].read_bytes(), self.raw)

    def test_hiflying_size_mismatch_and_truncated_header_are_not_decoded(self):
        valid = hiflying_fixture(self.raw)
        for data in (valid[:-1], valid + b'padding', valid[:20]):
            self.sample.write_bytes(data)
            inspection = formats.probe(self.sample)
            self.assertTrue(inspection['container']['validationErrors'])
            result = formats.extract_lzma(self.sample, self.root, inspection)
            self.assertEqual(result['status'], 'failed')
            self.assertNotIn('path', result)

    def test_corrupt_stream_never_leaves_a_validated_payload(self):
        data = bytearray(hiflying_fixture(self.raw))
        data[269:279] = b'\xff' * 10
        self.sample.write_bytes(data)
        result = formats.extract_lzma(self.sample, self.root, formats.probe(self.sample))
        self.assertEqual(result['status'], 'failed')
        self.assertTrue(result['attempts'])
        self.assertEqual(list(self.root.glob('payload*')), [])

    def test_expansion_limit_discards_partial_output(self):
        self.sample.write_bytes(hiflying_fixture(self.raw))
        candidate = formats.probe(self.sample)['compressionCandidates'][0]
        target = self.root / 'limited.bin'
        with self.assertRaisesRegex(ValueError, 'output limit'):
            formats.decode_lzma(self.sample, target, candidate, max_output=100)
        self.assertFalse(target.exists())
        self.assertFalse(target.with_suffix('.partial').exists())

    def test_stream_without_end_is_not_a_success_even_if_header_is_valid(self):
        data = hiflying_fixture(self.raw)[256:-8]
        self.sample.write_bytes(data)
        result = formats.extract_lzma(self.sample, self.root, formats.probe(self.sample))
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(list(self.root.glob('payload*')), [])

    def test_generic_header_scan_is_bounded(self):
        self.sample.write_bytes(b'\0' * (formats.HEADER_SCAN_BYTES + 128) + hiflying_fixture(self.raw)[256:])
        inspection = formats.probe(self.sample)
        self.assertEqual(inspection['compressionCandidates'], [])
        self.assertLessEqual(inspection['scannedHeaderBytes'], formats.HEADER_SCAN_BYTES + 12)

    def test_producer_input_file_does_not_count_as_extracted_child(self):
        report = self.root / 'unblob.json'
        report.write_text(json.dumps([{'task': {'depth': 0}, 'reports': [{'__typename__': 'StatReport'}], 'subtasks': []}]))
        summary = formats.summarize_unblob(report)
        self.assertEqual(summary['processedChildTasks'], 0)
        self.assertTrue(summary['reportReadable'])


if __name__ == '__main__':
    unittest.main()
