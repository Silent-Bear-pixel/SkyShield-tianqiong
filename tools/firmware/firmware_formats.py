"""Bounded static container probes, independent of filename extensions.

Signatures are candidates, never proof of encryption or successful extraction.
LZMA is accepted only after reaching stream EOF and checking declared lengths.
"""
import contextlib
import hashlib
import json
import lzma
import struct

HF_MAGIC = b'HF-LPx70x1 Image'
HEADER_SCAN_BYTES = 64 * 1024
MAX_CANDIDATES = 16
MAX_DECOMPRESSED = 1024**3
LZMA_MEMORY_LIMIT = 128 * 1024**2
UNKNOWN_SIZE = (1 << 64) - 1


def lzma_header(data, offset):
    if offset + 13 > len(data):
        return None
    properties, dictionary, size = struct.unpack_from('<BIQ', data, offset)
    # liblzma supports lc + lp <= 4. A canonical dictionary is 2**n or
    # 3 * 2**n. In particular, a 4 KiB dictionary is valid, despite being
    # absent from the bundled Unblob signature's dictionary patterns.
    lc, rest = properties % 9, properties // 9
    lp, pb = rest % 5, rest // 5
    canonical = dictionary > 0 and (dictionary & (dictionary - 1) == 0 or
                                    dictionary % 3 == 0 and (dictionary // 3) & (dictionary // 3 - 1) == 0)
    if pb > 4 or lc + lp > 4 or not canonical or not 4096 <= dictionary <= LZMA_MEMORY_LIMIT:
        return None
    if size != UNKNOWN_SIZE and not 0 < size <= MAX_DECOMPRESSED:
        return None
    return {'offset': offset, 'compression': 'lzma-alone', 'dictionarySize': dictionary,
            'declaredUncompressedSize': None if size == UNKNOWN_SIZE else size}


def probe(path):
    size = path.stat().st_size
    with path.open('rb') as stream:
        header = stream.read(HEADER_SCAN_BYTES + 13)
    result = {'headerHex': header[:64].hex(' '), 'fileSize': size,
              'scope': 'header candidates only; decoding must validate the stream; high entropy does not prove encryption'}
    if header.startswith(HF_MAGIC):
        container = {'format': 'hiflying-lpx70-v1', 'magic': HF_MAGIC.decode(),
                     'headerSize': 256, 'payloadOffset': 256}
        errors = []
        if len(header) < 269:
            errors.append('truncated HiFlying header or LZMA header')
        else:
            compressed = struct.unpack_from('<I', header, 16)[0]
            unpacked = struct.unpack_from('<I', header, 28)[0]
            container.update(declaredPayloadSize=compressed, actualPayloadSize=size - 256,
                             declaredUncompressedSize=unpacked)
            candidate = lzma_header(header, 256)
            if compressed != size - 256:
                errors.append('HiFlying payload length does not match file size')
            if candidate is None:
                errors.append('unsupported or invalid HiFlying LZMA header')
            elif candidate['declaredUncompressedSize'] != unpacked:
                errors.append('HiFlying and LZMA uncompressed lengths disagree')
            else:
                container['compression'] = candidate
        container['validationErrors'] = errors
        result.update(container=container, compressionCandidates=[] if errors else [container['compression']],
                      scannedHeaderBytes=min(size, 269), candidatesTruncated=False)
        return result
    candidates = []
    truncated = False
    scanned = 0
    for offset in range(min(HEADER_SCAN_BYTES, max(0, len(header) - 12))):
        scanned = offset + 13
        candidate = lzma_header(header, offset)
        if candidate:
            if len(candidates) == MAX_CANDIDATES:
                truncated = True
                break
            candidates.append(candidate)
    result.update(compressionCandidates=candidates, scannedHeaderBytes=scanned, candidatesTruncated=truncated)
    return result


def decode_lzma(path, destination, candidate, max_output=MAX_DECOMPRESSED):
    """Stream to a private artifact; discard incomplete/corrupt/over-limit data."""
    temporary = destination.with_suffix('.partial')
    total = 0
    sha = hashlib.sha256()
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=LZMA_MEMORY_LIMIT)
    try:
        with path.open('rb') as source, temporary.open('xb') as target:
            source.seek(candidate['offset'])
            while not decoder.eof:
                data = source.read(128 * 1024) if decoder.needs_input else b''
                if decoder.needs_input and not data:
                    raise ValueError('truncated LZMA stream; EOF was not reached')
                chunk = decoder.decompress(data, max_length=min(128 * 1024, max_output - total + 1))
                total += len(chunk)
                if total > max_output:
                    raise ValueError('LZMA extraction output limit; coverage incomplete')
                target.write(chunk)
                sha.update(chunk)
            end = source.tell() - len(decoder.unused_data)
        expected = candidate['declaredUncompressedSize']
        if total == 0 or expected is not None and expected != total:
            raise ValueError('LZMA decoded size does not match declared length')
        temporary.replace(destination)
        return {**candidate, 'compressedSize': end - candidate['offset'], 'size': total,
                'sha256': sha.hexdigest(), 'streamEOF': True, 'trailingBytes': path.stat().st_size - end}
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def extract_lzma(path, output, inspection):
    """Try bounded header candidates and retain only a verified payload."""
    attempts = []
    for candidate in inspection['compressionCandidates']:
        destination = output / ('payload-%08x.bin' % candidate['offset'])
        try:
            decoded = decode_lzma(path, destination, candidate)
            if inspection.get('container') and decoded['trailingBytes'] != 0:
                destination.unlink()
                raise ValueError('HiFlying payload contains bytes beyond the LZMA stream')
            return {'status': 'complete', 'payload': decoded, 'path': destination, 'attempts': attempts}
        except (lzma.LZMAError, ValueError) as error:
            attempts.append({'offset': candidate['offset'], 'error': str(error)})
    return {'status': 'failed' if attempts or inspection.get('container') else 'unrecognized', 'attempts': attempts}


def summarize_unblob(path):
    """The CLI's 'files: 1' includes the input. Use task depth to count children."""
    try:
        if path.stat().st_size > 6 * 1024**2:
            return {'reportReadable': False, 'reason': 'producer report exceeds summary limit; read it in pages'}
        data = json.loads(path.read_text())
        if not isinstance(data, list):
            raise ValueError('unexpected Unblob report schema')
        children = sum(1 for item in data if item.get('task', {}).get('depth', 0) > 0)
        problems = []

        def visit(value):
            if isinstance(value, dict):
                kind = str(value.get('__typename__', ''))
                if ('error' in kind.lower() or 'unknown' in kind.lower()) and len(problems) < 16:
                    problems.append({'type': kind, 'detail': str(value)[:600]})
                for child in value.values():
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)

        visit(data)
        return {'reportReadable': True, 'processedChildTasks': children, 'problems': problems,
                'scope': 'no child task means no recognized inner content, not encryption; consult the full producer report'}
    except (OSError, ValueError, AttributeError, RecursionError) as error:
        return {'reportReadable': False, 'reason': str(error)}
