"""Discover installed processors and describe raw imports without a CPU allowlist."""
import json
import os
from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET

import program_image


def languages():
    root = Path(os.environ.get('GHIDRA_INSTALL_DIR', '/missing')) / 'Ghidra/Processors'
    result = []
    for path in sorted(root.rglob('*.ldefs')):
        for language in ET.parse(path).getroot().findall('language'):
            result.append({'languageId': language.get('id'), 'processor': language.get('processor'),
                'endian': language.get('endian'), 'addressBits': int(language.get('size')),
                'description': language.findtext('description'), 'deprecated': language.get('deprecated') == 'true',
                'compilerSpecs': [{'id': c.get('id'), 'name': c.get('name')} for c in language.findall('compiler')]})
    return sorted(result, key=lambda r: (r['deprecated'], r['languageId']))


def catalog(query, offset):
    rows = [r for r in languages() if query.lower() in json.dumps(r).lower()]
    return {'status': 'complete' if rows else 'partial', 'languages': rows[offset:offset + 50],
            'nextOffset': min(len(rows), offset + 50), 'hasMore': offset + 50 < len(rows), 'total': len(rows),
            'scope': 'Installed decoder/compiler capabilities, not evidence of the target architecture'}


def prepare(path, output, req):
    language = next((r for r in languages() if r['languageId'] == req.get('languageId')), None)
    if language is None:
        raise ValueError('unknown languageId; query languages for installed processors')
    compiler = req.get('compilerSpecId') or 'default'
    if compiler not in [c['id'] for c in language['compilerSpecs']]:
        raise ValueError('compilerSpecId is not installed for this language; query languages')
    reason = req.get('reason', '')
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 4000:
        raise ValueError('reason must describe architecture, address and compiler assumptions')
    base, entry = program_image.address(req.get('baseAddress')), program_image.address(req.get('entryPoint'))
    regions = program_image.memory_regions(path.stat().st_size, base, entry, language['addressBits'], req.get('memoryMap') or [])
    context = req.get('contextRegisters') or {}
    if not isinstance(context, dict) or len(context) > 16:
        raise ValueError('contextRegisters must be an object of at most 16 register settings')
    for key, value in context.items():
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', key):
            raise ValueError('invalid context register name')
        program_image.address(value)
    program = output / 'analysis.bin'
    with path.open('rb') as source, program.open('xb') as dest:
        shutil.copyfileobj(source, dest, 1024**2)
    original, derived = program_image.sha256(path), program_image.sha256(program)
    if original != derived:
        program.unlink(); raise ValueError('raw import copy did not preserve source bytes')
    model = {'kind': 'raw-analysis-model', 'version': 1, 'sourceSha256': original, 'programSha256': derived,
        'sourceSize': path.stat().st_size, 'sourceBytesPreserved': True, 'architecture': language['processor'],
        'languageId': language['languageId'], 'compilerSpecId': compiler, 'endian': language['endian'],
        'baseAddress': hex(base), 'entryPoint': hex(entry), 'contextRegisters': context, 'reason': reason,
        'memoryMap': [dict(r, address=hex(r['address'])) for r in regions],
        'limitations': ['Processor, compiler and mappings are caller-selected analysis assumptions.',
                        'The bytes are unchanged; no runtime behavior or complete function recovery is established.',
                        'Unmapped MMIO/ROM and unknown calling conventions or indirect calls require review.']}
    return program, model
