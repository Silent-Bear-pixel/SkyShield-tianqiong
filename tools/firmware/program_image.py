"""Create an explicitly synthetic ELF load model without changing source bytes."""
import hashlib
import json
import re
import struct

MAX_PROGRAM = 128 * 1024**2
MAX_MEMORY = 256 * 1024**2


def address(value):
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,16}', value):
        raise ValueError('address must be hexadecimal, e.g. 0x23000000')
    return int(value, 16)


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024**2), b''):
            h.update(block)
    return h.hexdigest()


def align(n, size=16):
    return (n + size - 1) // size * size


def riscv_elf_profile(path):
    with path.open('rb') as stream:
        header = stream.read(64)
    if len(header) < 52 or header[:4] != b'\x7fELF' or header[5] != 1 or struct.unpack_from('<H', header, 18)[0] != 243:
        return None
    if header[4] not in (1, 2) or header[4] == 2 and len(header) < 64:
        return None
    bits = 32 if header[4] == 1 else 64
    flags = struct.unpack_from('<I', header, 36 if bits == 32 else 48)[0]
    abi = ('ilp32' if bits == 32 else 'lp64') + {0: '', 2: 'f', 4: 'd', 6: 'q'}[flags & 6]
    return {'architecture': 'riscv' + str(bits), 'abi': abi}


def attributes(isa):
    # RISC-V psABI: format A, vendor subsection, Tag_File, Tag_RISCV_arch.
    tags = b'\x05' + isa.encode('ascii') + b'\0'
    file_tag = b'\x01' + struct.pack('<I', 5 + len(tags)) + tags
    vendor = b'riscv\0' + file_tag
    return b'A' + struct.pack('<I', 4 + len(vendor)) + vendor


def memory_regions(size, base, entry, bits, extra, alignment=1):
    if not 0 < size <= MAX_PROGRAM or not 1 <= bits <= 64:
        raise ValueError('load models support 1 byte through 128 MiB and up to 64-bit addresses')
    if base + size > 1 << bits or not base <= entry < base + size or entry % alignment:
        raise ValueError('entry must be aligned and within the mapped source image')
    regions = [{'name': '.firmware', 'address': base, 'size': size, 'offset': 0, 'permissions': 'rx'}]
    if not isinstance(extra, list) or len(extra) > 16:
        raise ValueError('memoryMap must contain at most 16 additional regions')
    for i, item in enumerate(extra):
        start = address(item.get('address')); length = item.get('size'); offset = item.get('offset')
        perms = item.get('permissions') or 'rw'
        if type(length) is not int or not 0 < length <= MAX_MEMORY or start + length > 1 << bits:
            raise ValueError('invalid memory region size/address')
        if offset is not None and (type(offset) is not int or offset < 0 or offset + length > size):
            raise ValueError('memory region source offset is outside the input')
        if perms not in ('r', 'rw', 'rx', 'rwx'):
            raise ValueError('invalid memory permissions')
        if any(start < r['address'] + r['size'] and r['address'] < start + length for r in regions):
            raise ValueError('overlapping virtual memory regions')
        regions.append({'name': '.mapped%d' % i, 'address': start, 'size': length,
                        'offset': offset, 'permissions': perms})
    if sum(r['size'] for r in regions) > MAX_MEMORY:
        raise ValueError('total load model exceeds 256 MiB')
    return regions


def prepare(path, output, req):
    arch = req.get('architecture')
    if arch not in ('riscv32', 'riscv64'):
        raise ValueError('prepare_program currently accepts riscv32 or riscv64')
    bits = 32 if arch == 'riscv32' else 64
    base, entry = address(req.get('baseAddress')), address(req.get('entryPoint'))
    isa, abi = req.get('instructionSet', ''), req.get('abi', '')
    if not re.fullmatch('rv' + str(bits) + r'i(m?)(a?)(f?)(d?)(c?)', isa):
        raise ValueError('declare an ordered base ISA such as rv32imafc; custom extensions need their own decoder')
    abis = {'ilp32': 0, 'ilp32f': 2, 'ilp32d': 4} if bits == 32 else {'lp64': 0, 'lp64f': 2, 'lp64d': 4}
    if abi not in abis or abi.endswith('f') and 'f' not in isa or abi.endswith('d') and 'd' not in isa:
        raise ValueError('ABI must agree with the declared ISA and word size')
    if 'd' in isa and 'f' not in isa:
        raise ValueError('the D extension requires F')
    reason = req.get('reason', '')
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 4000:
        raise ValueError('describe the evidence or assumptions for architecture, addresses and ABI in reason')
    size = path.stat().st_size
    regions = memory_regions(size, base, entry, bits, req.get('memoryMap') or [], 2 if 'c' in isa else 4)
    # RV32 attributes with versioned extensions are understood by REA's reader.
    isa_tag = 'rv' + str(bits) + 'i2p0' + ''.join('_' + ext + '2p0' for ext in isa[5:])
    attrs = attributes(isa_tag)
    names = b'\0' + b''.join(r['name'].encode() + b'\0' for r in regions) + b'.riscv.attributes\0.shstrtab\0'
    ehsize, phsize, shsize = (52, 32, 40) if bits == 32 else (64, 56, 64)
    payload_offset = align(ehsize + len(regions) * phsize, 4096)
    attrs_offset = align(payload_offset + size)
    names_offset = attrs_offset + len(attrs)
    sections_offset = align(names_offset + len(names))
    flags = abis[abi] | (1 if 'c' in isa else 0)
    ident = b'\x7fELF' + bytes([1 if bits == 32 else 2, 1, 1, 0]) + b'\0' * 8
    header = struct.pack('<HHIIIIIHHHHHH' if bits == 32 else '<HHIQQQIHHHHHH',
                         2, 243, 1, entry, ehsize, sections_offset, flags,
                         ehsize, phsize, len(regions), shsize, len(regions) + 3, len(regions) + 2)
    segments, sections, mapping = [], [b'\0' * shsize], []

    def section(name, kind, flags, virtual, off, length, alignment=1):
        return struct.pack('<IIIIIIIIII' if bits == 32 else '<IIQQQQIIQQ',
                           names.index(name.encode() + b'\0'), kind, flags, virtual, off, length, 0, 0, alignment, 0)

    for r in regions:
        backed = r['offset'] is not None
        off = payload_offset + r['offset'] if backed else 0
        length = r['size'] if backed else 0
        pf = 4 | (2 if 'w' in r['permissions'] else 0) | (1 if 'x' in r['permissions'] else 0)
        fields = (1, off, r['address'], r['address'], length, r['size'], pf, 1) if bits == 32 else (
                  1, pf, off, r['address'], r['address'], length, r['size'], 1)
        segments.append(struct.pack('<IIIIIIII' if bits == 32 else '<IIQQQQQQ', *fields))
        sf = 2 | (1 if 'w' in r['permissions'] else 0) | (4 if 'x' in r['permissions'] else 0)
        sections.append(section(r['name'], 1 if backed else 8, sf, r['address'], off, r['size']))
        mapping.append({**r, 'address': hex(r['address']), 'elfOffset': off if backed else None})
    sections.append(section('.riscv.attributes', 0x70000003, 0, 0, attrs_offset, len(attrs)))
    sections.append(section('.shstrtab', 3, 0, 0, names_offset, len(names)))
    program = output / 'analysis.elf'
    with program.open('xb') as dest, path.open('rb') as source:
        dest.write(ident + header + b''.join(segments))
        dest.seek(payload_offset)
        for block in iter(lambda: source.read(1024**2), b''):
            dest.write(block)
        dest.seek(attrs_offset); dest.write(attrs); dest.write(names)
        dest.seek(sections_offset); dest.write(b''.join(sections))
    # Independently compare the embedded source bytes before registering it.
    with program.open('rb') as stream:
        stream.seek(payload_offset)
        embedded = hashlib.sha256(stream.read(size)).hexdigest()
    if embedded != sha256(path):
        program.unlink()
        raise ValueError('converted image did not preserve source bytes')
    manifest = {'kind': 'synthetic-analysis-elf', 'version': 1, 'sourceSha256': embedded,
                'sourceSize': size, 'programSha256': sha256(program), 'architecture': arch,
                'baseAddress': hex(base), 'entryPoint': hex(entry), 'instructionSet': isa,
                'abi': abi, 'reason': reason, 'memoryMap': mapping, 'sourceBytesPreserved': True,
                'limitations': ['ELF headers, section names and permissions are analysis settings, not original firmware metadata.',
                                'The caller-supplied load model must be reviewed; conversion does not establish runtime reachability.',
                                'Unmapped RAM, ROM, MMIO, relocations and indirect calls can limit recovery.']}
    (output / 'analysis-model.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2))
    return program, manifest
