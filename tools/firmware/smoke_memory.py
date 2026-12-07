#!/usr/bin/env python3
"""Verify protocol discovery against real offline Ghidra, with/without symbols.

Only compiles and parses synthetic, bounded-copy functions; never runs them.
Usage: python3 tools/firmware/smoke_memory.py [image]
"""
from pathlib import Path
import subprocess
import tempfile

from smoke_worker import invoke


def main():
    with tempfile.TemporaryDirectory(prefix='skyshield-memory-smoke-') as tmp:
        root = Path(tmp)
        source, binary, stripped = root / 'fixture.c', root / 'fixture.elf', root / 'stripped.elf'
        source.write_text('''#include <stddef.h>
#include <string.h>
int http_request_parse(const char *src, size_t n) {
    char dst[64];
    if (n < 14 || n >= sizeof(dst)) return -1;
    if (memcmp(src, "Content-Length", 14)) return 0;
    memcpy(dst, src, n); dst[n] = 0; return dst[0];
}
int wlan_rx_data(const char *src, size_t n) {
    char frame[128];
    if (n < 12 || n > sizeof(frame)) return -1;
    if (memcmp(src, "ieee80211_rx", 12)) return 0;
    memcpy(frame, src, n); return frame[0];
}
int main(int argc, char **argv) {
    if (argc < 2) return 0;
    return http_request_parse(argv[1], strlen(argv[1])) + wlan_rx_data(argv[1], strlen(argv[1]));
}
''')
        subprocess.run(['cc', '-O0', '-g', '-fno-inline', '-fno-builtin', '-o', str(binary), str(source)], check=True)
        subprocess.run(['strip', '--strip-all', '-o', str(stripped), str(binary)], check=True)
        for sample in (binary, stripped):
            work = root / (sample.stem + '-work')
            work.mkdir()
            triage = invoke(sample, work, 'triage')
            categories = {row['category'] for row in triage['items']}
            assert {'wifi_input', 'http_input', 'memory_sink'} <= categories, triage
            assert all(row.get('kind') != 'finding' for row in triage['items'])
            if sample == binary:
                mapped = invoke(sample, work, 'security_map')
                kinds = {site['category'] for site in mapped['result']['sites']}
                assert {'wifi_input', 'http_input', 'sink'} <= kinds, mapped
            for literal in ('Content-Length', 'ieee80211_rx'):
                matches = invoke(sample, work, 'search_strings', query=literal, backend='ghidra')['result']['matches']
                assert matches, (sample.name, literal)
                callers = set()
                for match in matches:
                    refs = invoke(sample, work, 'xrefs', address=match['address'], backend='ghidra')['result']['references']
                    callers.update(ref['function']['address'] for ref in refs if ref.get('function'))
                assert callers, (sample.name, literal, 'no code references')
                for address in callers:
                    code = invoke(sample, work, 'analyze_function', procedure=address, backend='ghidra')['result']
                    assert 'memcpy' in code.get('decompiled', '') and 'if (' in code['decompiled'], code
            print(f'{sample.name}: protocol clues -> mapped references -> bounds/copy code verified; fixture never executed', flush=True)


if __name__ == '__main__':
    main()
