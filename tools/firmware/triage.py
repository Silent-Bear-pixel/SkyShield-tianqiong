"""Deterministic static inventory and candidate index. Never executes inputs."""
import hashlib
import json
import os
import re
import uuid
from pathlib import Path

CHUNK = 1024 * 1024
OVERLAP = 2048
PAGE = 40
SCANNER_VERSION = 2
# Quoted JSON keys, camelCase and shell/config assignments are all common in
# firmware. These are candidates: context and credential validity need review.
ASSIGNMENT = re.compile(
    rb'''(?i)["']?((?:app|client|api|access|refresh)[_-]?(?:secret|key|token|id)|password|passwd|pwd|secret|token|api_key|community|psk)["']?\s*[:=]\s*["']?([^\x00\r\n"'\s,;}]{3,1024})''')
PRIVATE_KEY = re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----')
# These identify review entry points, not vulnerable code. Keep the exact
# literal for mapped-address searches and xrefs, including stripped programs.
WIFI_INPUT = re.compile(rb'(?i)\b(?:ieee80211[A-Za-z0-9_]*|802\.11|(?:wifi|wlan|wlc)_[A-Za-z0-9_]*(?:rx|recv|input|mgmt|frame|assoc)[A-Za-z0-9_]*|(?:rx|recv|mgmt)_[A-Za-z0-9_]*(?:wifi|wlan)[A-Za-z0-9_]*|(?:reassoc|assoc|probe|auth)_(?:req|resp)[A-Za-z0-9_]*|(?:SSID|RSN|WPA)[ _](?:IE|element))\b')
HTTP_INPUT = re.compile(rb'(?i)\b(?:HTTP/[12](?:\.[01])?|Content-Length|Transfer-Encoding|multipart/form-data|application/x-www-form-urlencoded|QUERY_STRING|CONTENT_LENGTH|REQUEST_METHOD|(?:http|cgi|webs)_[A-Za-z0-9_]*(?:parse|request|header|body|recv|read|decode|handler)[A-Za-z0-9_]*)\b')
MEMORY_SINK = re.compile(rb'\b(?:memcpy|memmove|strcpy|strncpy|strcat|strncat|sprintf|vsprintf|snprintf|vsnprintf|sscanf|scanf|gets|alloca)\b')
MEMORY_PATTERNS = ((WIFI_INPUT, 'wifi_input'), (HTTP_INPUT, 'http_input'), (MEMORY_SINK, 'memory_sink'))
SCRIPT_SUFFIXES = {'.sh', '.py', '.lua', '.php', '.cgi', '.pl', '.js'}
CONFIG_SUFFIXES = {'.conf', '.cfg', '.json', '.ini', '.yaml', '.yml', '.xml'}


def file_kind(path, head):
    if head.startswith(b'\x7fELF'):
        return 'binary'
    if head[:2] == b'MZ' or head[:4] in (b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe'):
        return 'binary'
    if head.startswith(b'#!') or path.suffix.lower() in SCRIPT_SUFFIXES:
        return 'script'
    if path.suffix.lower() in CONFIG_SUFFIXES or path.name in ('passwd', 'shadow', 'inittab', 'fstab', 'rcS'):
        return 'configuration'
    return None


def candidates(path):
    """Streaming scan with byte offsets, including matches crossing chunks."""
    with path.open('rb') as source:
        cursor = 0
        seen_clues = set()
        while True:
            block = source.read(CHUNK + OVERLAP)
            if not block:
                break
            final = len(block) < CHUNK + OVERLAP
            for pattern, category in ((ASSIGNMENT, 'credential'), (PRIVATE_KEY, 'private_key')):
                for match in pattern.finditer(block):
                    if not final and match.start() >= CHUNK:
                        continue
                    yield {'kind': 'candidate', 'category': category, 'offset': cursor + match.start(),
                           'label': match.group(1).decode('ascii', 'replace') if category == 'credential' else 'private key',
                           'excerpt': block[max(0, match.start() - 64):min(len(block), match.end() + 96)].decode('utf-8', 'replace')}
            for pattern, category in MEMORY_PATTERNS:
                for match in pattern.finditer(block):
                    if not final and match.start() >= CHUNK:
                        continue
                    clue = (category, match.group())
                    if clue in seen_clues:
                        continue
                    seen_clues.add(clue)
                    literal = match.group().decode('ascii')
                    yield {'kind': 'candidate', 'category': category, 'offset': cursor + match.start(),
                           'label': literal, 'query': literal,
                           'reason': 'First occurrence of this literal; search all mapped occurrences and follow references. Review input length, destination capacity and bounds before claiming a vulnerability.',
                           'excerpt': block[max(0, match.start() - 64):min(len(block), match.end() + 96)].decode('utf-8', 'replace')}
            if final:
                break
            cursor += CHUNK
            source.seek(cursor)


def inventory(root):
    if root.is_file():
        yield root
        return
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != '.private' and not (Path(directory) / d).is_symlink())
        for name in sorted(names):
            path = Path(directory) / name
            if not path.is_symlink() and path.is_file():
                yield path


def scan(root, work, sample, offset, prepared=False):
    def relative(path):
        return 'firmware' if path == sample else str(path.relative_to(work))

    entries = list(inventory(root))
    # Only successful, complete indexes are reused; changed artifacts get a new
    # key. Entries and chunks are streamed so large images don't fill RAM.
    stamp = hashlib.sha256(f'{SCANNER_VERSION}\0{prepared}\0{relative(root)}'.encode())
    for path in entries:
        stat = path.stat()
        stamp.update(f'{relative(path)}\0{stat.st_size}\0{stat.st_mtime_ns}\0'.encode())
    cache = work / '.private' / 'triage'
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    index = cache / (stamp.hexdigest() + '.jsonl')
    meta = cache / (stamp.hexdigest() + '.json')
    if not meta.is_file():
        counts = {'files': 0, 'bytes': 0, 'components': 0, 'candidates': 0, 'gaps': 0, 'items': 0}
        tmp = index.with_suffix('.' + uuid.uuid4().hex + '.tmp')
        with tmp.open('w') as out:
            def save(item):
                identity = json.dumps([item['kind'], item['path'], item.get('category'), item.get('offset')])
                item['id'] = hashlib.sha256(identity.encode()).hexdigest()[:32]
                out.write(json.dumps(item, ensure_ascii=False) + '\n')
                counts['items'] += 1
            for path in entries:
                name = relative(path)
                try:
                    size = path.stat().st_size
                    with path.open('rb') as source:
                        head = source.read(512)
                    kind = 'binary' if prepared and path == root else file_kind(path, head)
                    if kind:
                        save({'kind': 'component', 'category': kind, 'path': name, 'size': size,
                              'label': path.name, 'reason': 'Inspect entry points, parser boundaries, authentication, secrets and update paths as applicable'})
                        counts['components'] += 1
                    for candidate in candidates(path):
                        save(dict(candidate, path=name, artifactKind=kind or 'unknown'))
                        counts['candidates'] += 1
                    counts['files'] += 1
                    counts['bytes'] += size
                except (OSError, ValueError) as error:
                    save({'kind': 'gap', 'category': 'unreadable', 'path': name, 'label': path.name, 'reason': str(error)})
                    counts['gaps'] += 1
        tmp.replace(index)
        temporary_meta = tmp.with_suffix('.meta')
        temporary_meta.write_text(json.dumps(counts))
        temporary_meta.replace(meta)
    counts = json.loads(meta.read_text())
    rows = []
    with index.open() as source:
        for number, line in enumerate(source):
            if number < offset:
                continue
            if len(rows) == PAGE:
                break
            rows.append(json.loads(line))
    return {'status': 'partial', 'root': relative(root), 'items': rows, 'counts': counts,
            'nextOffset': offset + len(rows), 'hasMore': offset + len(rows) < counts['items'],
            'scannerVersion': SCANNER_VERSION,
            'scope': 'Static component, credential, Wi-Fi/HTTP input and memory-write candidates, not verified vulnerabilities. Repeated protocol/sink literals are grouped; inspect all mapped references. Missing strings, stripped/inline code and unextracted regions still require code review.'}
