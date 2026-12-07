import json
import unittest
import reverse_result


class ReverseResultTests(unittest.TestCase):
    def test_rea_repeated_envelope_has_lossless_bounded_pages(self):
        rows = [{'address': hex(n), 'name': f'function_{n}'} for n in range(1973)]
        body = {'normalized_result': rows, 'limitations': ['static only']}
        envelope = {'structuredContent': body, 'content': [{'type': 'text', 'text': json.dumps(body)}]}
        found = []
        offset = 0
        while True:
            result = reverse_result.page(envelope, 'list_procedures', offset)
            self.assertLess(len(json.dumps(result)), 5000)
            page = result['result']
            found.extend(page['functions'])
            if not page['hasMore']:
                break
            offset = page['nextOffset']
        self.assertEqual(found, rows)

    def test_native_offset_is_not_applied_twice(self):
        observed = [{'instruction': 'native page'}]
        result = reverse_result.page({'structuredContent': {'normalized_result': observed}}, 'trace_native_values', 1000)
        self.assertEqual(result['result'], observed)

    def test_text_envelope_and_malformed_diagnostic(self):
        result = reverse_result.page({'content': [{'type': 'text', 'text': '{diagnostic not json'},
            {'type': 'text', 'text': '{"normalized_result":[{"name":"f"}]}'}]}, 'list_procedures')
        self.assertEqual(result['result']['functions'], [{'name': 'f'}])
