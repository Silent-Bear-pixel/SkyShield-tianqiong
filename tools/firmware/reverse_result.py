"""Compact REA envelopes without dropping the underlying exported evidence."""
import json


def decoded(result):
    value = result.get('structuredContent')
    if not isinstance(value, dict):
        value = result
        for item in result.get('content', []):
            if item.get('type') == 'text':
                try:
                    parsed = json.loads(item.get('text', ''))
                except (ValueError, TypeError):
                    continue
                if isinstance(parsed, dict):
                    value = parsed
                    break
    return value


def page(result, operation, offset=0):
    envelope = decoded(result)
    value = envelope.get('normalized_result', envelope.get('result', envelope))
    result = {}
    if isinstance(value, list) and operation in ('list_procedures', 'search_procedures', 'search_strings', 'xrefs'):
        name = {'list_procedures': 'functions', 'search_procedures': 'functions',
                'search_strings': 'matches', 'xrefs': 'references'}.get(operation, 'items')
        result = {name: value[offset:offset + 40], 'total': len(value),
                  'nextOffset': offset + len(value[offset:offset + 40]), 'hasMore': offset + 40 < len(value)}
    else:
        # trace_native_values already applies its native offset/limit. Applying
        # the platform offset a second time silently drops the next page.
        result = value
    return {'result': result, 'limitations': envelope.get('limitations', []),
            'scope': 'Static observations; candidates and recovered functions require review, not proof of safety or exploitability'}
