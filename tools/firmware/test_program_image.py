import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

import program_image


class ProgramImageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / 'source.bin'
        self.raw = struct.pack('<II', 0x00150513, 0x00008067) + b'static fixture\0'
        self.source.write_bytes(self.raw)
        self.req = {'architecture': 'riscv32', 'baseAddress': '0x23000000', 'entryPoint': '0x23000000',
                    'instructionSet': 'rv32imac', 'abi': 'ilp32', 'reason': 'Generated test: addi a0,a0,1; ret'}

    def tearDown(self):
        self.temp.cleanup()

    def test_rv32_header_and_source_bytes(self):
        program, model = program_image.prepare(self.source, self.root, self.req)
        data = program.read_bytes()
        self.assertEqual(data[:7], b'\x7fELF\x01\x01\x01')
        self.assertEqual(struct.unpack_from('<H', data, 18)[0], 243)
        self.assertEqual(struct.unpack_from('<I', data, 24)[0], 0x23000000)
        self.assertEqual(struct.unpack_from('<I', data, 36)[0], 1)
        off = model['memoryMap'][0]['elfOffset']
        self.assertEqual(data[off:off + len(self.raw)], self.raw)
        self.assertEqual(self.source.read_bytes(), self.raw)
        self.assertEqual(model['sourceSha256'], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(model['kind'], 'synthetic-analysis-elf')

    def test_rv64_addresses_are_not_truncated(self):
        req = dict(self.req, architecture='riscv64', instructionSet='rv64imafdc', abi='lp64d',
                   baseAddress='0x123000000', entryPoint='0x123000004')
        program, _ = program_image.prepare(self.source, self.root, req)
        data = program.read_bytes()
        self.assertEqual(data[4], 2)
        self.assertEqual(struct.unpack_from('<Q', data, 24)[0], 0x123000004)
        self.assertEqual(struct.unpack_from('<I', data, 48)[0], 5)

    def test_memory_alias_and_uninitialized_memory_preserve_provenance(self):
        req = dict(self.req, memoryMap=[{'address': '0x42000000', 'size': 4, 'offset': 8, 'permissions': 'rw'},
                                      {'address': '0x42001000', 'size': 4096, 'permissions': 'rw'}])
        program, model = program_image.prepare(self.source, self.root, req)
        data = program.read_bytes(); first, second, third = model['memoryMap']
        self.assertEqual(second['elfOffset'], first['elfOffset'] + 8)
        self.assertEqual(data[second['elfOffset']:second['elfOffset'] + 4], self.raw[8:12])
        self.assertIsNone(third['elfOffset'])
        # Second and third ELF32 program headers: actual file size vs BSS.
        self.assertEqual(struct.unpack_from('<I', data, 52 + 32 + 16)[0], 4)
        self.assertEqual(struct.unpack_from('<I', data, 52 + 64 + 16)[0], 0)

    def test_invalid_load_models_do_not_create_programs(self):
        changes = [{'baseAddress': '0xfffffff0'}, {'entryPoint': '0x23001000'}, {'entryPoint': '0x23000001'},
                   {'abi': 'ilp32f'}, {'instructionSet': 'rv32imadc'}, {'reason': ''},
                   {'memoryMap': [{'address': '0x23000000', 'size': 16}]},
                   {'memoryMap': [{'address': '0x42000000', 'size': 16, 'offset': 1000}]}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                program_image.prepare(self.source, self.root, dict(self.req, **change))
        self.assertFalse((self.root / 'analysis.elf').exists())

    def test_single_float_is_recorded_without_masquerading_as_double_float(self):
        program, model = program_image.prepare(self.source, self.root,
                    dict(self.req, instructionSet='rv32imafc', abi='ilp32f'))
        self.assertEqual(struct.unpack_from('<I', program.read_bytes(), 36)[0], 3)
        self.assertEqual(model['abi'], 'ilp32f')


if __name__ == '__main__':
    unittest.main()
