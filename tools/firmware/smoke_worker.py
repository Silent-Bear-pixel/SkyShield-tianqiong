#!/usr/bin/env python3
"""Exercise the built offline image on disposable, generated static fixtures.

Never executes the compiled fixture. Requires Docker and a host C compiler.
Usage: python3 tools/firmware/smoke_worker.py [image]
"""
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import sys
import struct
import tarfile
import tempfile
import uuid

IMAGE = sys.argv[1] if len(sys.argv) > 1 else 'skyshield-firmware-worker:1.0'


def base():
    return ['docker', 'run', '--rm', '--init', '--network', 'none', '--read-only',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '256',
            '--memory', '6g', '--cpus', '2', '--user', f'{os.getuid()}:{os.getgid()}',
            '--tmpfs', '/tmp:rw,nosuid,nodev,size=1g']


def invoke(sample, work, operation, **request):
    command = base() + ['-i', '--mount', f'type=bind,source={sample},target=/sample.bin,readonly',
                        '--mount', f'type=bind,source={work},target=/work', IMAGE, 'analyze']
    payload = {'request': {'operation': operation, 'path': 'firmware', **request},
               'imageSha256': hashlib.sha256(sample.read_bytes()).hexdigest(), 'invocationId': str(uuid.uuid4())}
    completed = subprocess.run(command, input=json.dumps(payload), text=True, capture_output=True, timeout=1800, check=True)
    result = json.loads(completed.stdout)
    if result.get('status') not in ('complete', 'partial'):
        raise AssertionError(f'{operation}: {json.dumps(result, ensure_ascii=False)[:3000]}')
    print(f'{operation}: {result["status"]}', flush=True)
    return result


def main():
    doctor = json.loads(subprocess.check_output(base() + [IMAGE, 'doctor'], text=True, timeout=30))
    assert all(row['available'] for row in doctor), doctor
    print(f'doctor: {len(doctor)} tools available', flush=True)
    with tempfile.TemporaryDirectory(prefix='skyshield-firmware-smoke-') as temporary:
        root = Path(temporary); work = root / 'work'; work.mkdir()
        source = root / 'fixture.c'; binary = root / 'fixture.elf'
        source.write_text('#include <stddef.h>\n#include <string.h>\n'
                          'const char *marker = "SkyShield static fixture appSecret=fixture-secret-only";\n'
                          'int parse_frame(const char *src, size_t n) { char b[32]; if(n >= sizeof(b)) return -1; memcpy(b,src,n); b[n]=0; return (unsigned char)b[0]; }\n'
                          'int f(int x) { return x + 1; }\n'
                          'int main(void) { return parse_frame(marker, 8); }\n' +
                          '\n'.join(f'int fixture_fn_{n}(int x) {{ return x + {n}; }}' for n in range(85)))
        subprocess.run(['cc', '-O0', '-g', '-fno-inline', '-o', str(binary), str(source)], check=True)
        invoke(binary, work, 'inventory')
        invoke(binary, work, 'elf')
        invoke(binary, work, 'rules')
        triage = invoke(binary, work, 'triage')
        assert triage['counts']['components'] == 1
        assert any(row['label'] == 'appSecret' for row in triage['items'])
        procedures = invoke(binary, work, 'list_procedures')
        assert 'parse_frame' in json.dumps(procedures), 'Ghidra did not recover fixture function'
        assert len(procedures['result']['functions']) == 40 and procedures['result']['hasMore']
        page2 = invoke(binary, work, 'list_procedures', offset=procedures['result']['nextOffset'])
        assert page2['queryReused'], 'REA imported again instead of paging its existing result'
        assert page2['result']['functions'] != procedures['result']['functions']
        assert len(json.dumps(procedures)) < 64000, 'duplicate MCP envelopes crowded out function data'
        decompiled = invoke(binary, work, 'analyze_function', procedure='parse_frame')
        assert 'parse_frame' in json.dumps(decompiled), 'decompilation missing'
        assert (work / decompiled['bundlePath']).is_file(), 'REA evidence bundle missing'
        invoke(binary, work, 'trace_native_values', procedure='parse_frame')
        invoke(binary, work, 'search_strings', query='SkyShield')
        mapped = invoke(binary, work, 'security_map')
        assert any('memcpy' in row['symbol'] for row in mapped['result']['sites'])
        instructions = invoke(binary, work, 'disassemble', procedure='parse_frame', length=128)
        assert instructions['result']['codeAvailable'] and instructions['result']['instructions']
        # Hex-looking function names must not be mistaken for addresses.
        named = invoke(binary, work, 'disassemble', procedure='f', length=64)
        assert named['result']['codeAvailable'] and named['result']['address'] != '0xf'
        recovered = invoke(binary, work, 'recover_function', address=instructions['result']['address'], reason='fixture known function entry from disassembly')
        assert recovered['result']['created'] is False, 'existing function was speculatively split'
        # HiFlying-style 256-byte container with a 4 KiB dictionary: both
        # signature scanners miss this legal LZMA stream. Validate the whole
        # extraction -> artifact -> REA path with a generated ELF, not by
        # pretending a real RISC-V raw image is an ELF.
        raw = binary.read_bytes()
        packed = bytearray(lzma.compress(raw, format=lzma.FORMAT_ALONE,
            filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 4096}]))
        struct.pack_into('<Q', packed, 5, len(raw))
        header = bytearray(256); header[:16] = b'HF-LPx70x1 Image'
        struct.pack_into('<I', header, 16, len(packed)); struct.pack_into('<I', header, 28, len(raw))
        wrapped = root / 'wrapped.bin'; wrapped.write_bytes(header + packed)
        wrapped_info = invoke(wrapped, work, 'inventory')
        assert wrapped_info['formatProbe']['container']['format'] == 'hiflying-lpx70-v1'
        decoded = invoke(wrapped, work, 'extract')['decodedPayload']
        assert decoded['streamEOF'] and decoded['size'] == len(raw)
        assert decoded['sha256'] == hashlib.sha256(raw).hexdigest()
        assert (work / decoded['path']).read_bytes() == raw
        derived = invoke(wrapped, work, 'list_procedures', path=decoded['path'])
        assert 'parse_frame' in json.dumps(derived), 'REA did not open the extracted ELF'
        tree = root / 'rootfs'; (tree / 'etc').mkdir(parents=True); (tree / 'usr/bin').mkdir(parents=True)
        (tree / 'etc/os-release').write_text('ID=buildroot\nVERSION_ID="2024.02"\n')
        (tree / 'etc/passwd').write_text('fixture:x:1000:1000:Static fixture:/nonexistent:/bin/false\n')
        (tree / 'usr/bin/fixture').write_bytes(binary.read_bytes())
        archive = root / 'firmware.tar'
        with tarfile.open(archive, 'w') as tar: tar.add(tree, arcname='rootfs')
        invoke(archive, work, 'regions')
        extracted = invoke(archive, work, 'extract')
        listing = invoke(archive, work, 'files', path=extracted['outputDirectory'])
        assert 'passwd' in json.dumps(listing), 'archive extraction did not produce fixture files'
        sbom = invoke(archive, work, 'sbom', path=extracted['outputDirectory'])
        invoke(archive, work, 'cve', path=sbom['sbomPath'])
        # Machine code is data only: addi a0,a0,1; ret. No RISC-V toolchain
        # or emulator is needed to verify conversion and decompilation.
        riscv = root / 'rv32.bin'
        riscv.write_bytes(struct.pack('<II', 0x00150513, 0x00008067) + b'SkyShield RV32 static fixture\0')
        profile = dict(architecture='riscv32', baseAddress='0x23000000', entryPoint='0x23000000',
                       instructionSet='rv32imac', abi='ilp32', reason='Generated RV32I instruction fixture at the stated test base')
        rea_result = invoke(riscv, work, 'analyze_function', format='raw-binary', backend='rea',
                            procedure='0x23000000', **profile)
        assert rea_result['backend'] == 'rea' and rea_result['analysisModel']['sourceBytesPreserved']
        # Preserve single-float declarations; current REA rejects this lane,
        # so auto must actually use the alternative headless backend.
        prepared = invoke(riscv, work, 'prepare_program', **dict(profile, instructionSet='rv32imafc', abi='ilp32f'))
        converted = prepared['programPath']
        headless = invoke(riscv, work, 'analyze_function', path=converted, procedure='0x23000000', backend='auto')
        assert headless['backend'] == 'ghidra' and headless['fallbackFrom']['status'] == 'failed'
        assert '+ 1' in headless['result']['decompiled'], headless['result']
        assert 'callingConventionLimitations' in headless
        values = invoke(riscv, work, 'trace_native_values', path=converted, procedure='0x23000000', backend='ghidra')
        assert values['projectReused'] and values['result']['operations']
        matches = invoke(riscv, work, 'search_strings', path=converted, query='SkyShield', backend='ghidra')
        assert matches['result']['matches'][0]['address'] == '0x23000008'
        # Different instruction sets and byte orders use discovered Ghidra
        # profiles, with no HiFlying/RISC-V assumptions or ELF conversion.
        for name, language, raw, base_address, context in [
            ('mips-be', 'MIPS:BE:32:default', struct.pack('>III', 0x24020007, 0x03e00008, 0), '0x80000000', {}),
            ('arm-thumb', 'ARM:LE:32:Cortex', struct.pack('<HH', 0x2007, 0x4770), '0x08000000', {'TMode': '0x1'}),
        ]:
            sample = root / (name + '.bin'); sample.write_bytes(raw)
            catalog = invoke(sample, work, 'languages', query=language)
            assert catalog['languages'][0]['languageId'] == language
            prepared = invoke(sample, work, 'prepare_program', languageId=language, compilerSpecId='default',
                baseAddress=base_address, entryPoint=base_address, contextRegisters=context,
                reason='Generated return-seven fixture at an explicit test base')
            result = invoke(sample, work, 'analyze_function', path=prepared['programPath'], procedure=base_address)
            assert result['backend'] == 'ghidra' and '7' in result['result']['decompiled']
        handlers = invoke(archive, work, 'formats')
        assert any('tar' in name for name in handlers['handlers']) or handlers['hasMore']
    print('Offline static smoke passed; no fixture executable was run.', flush=True)


if __name__ == '__main__': main()
