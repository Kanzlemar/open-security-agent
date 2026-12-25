import unittest
from open_security_agent import sigma_check

class SigmaCheckTest(unittest.TestCase):
    def test_valid_rule_parsing(self):
        raw = b"""---
action: global
logsource:
  product: linux
---
title: Valid Rule
logsource:
  category: process_creation
condition: selection
"""
        docs = sigma_check._parse_rule_documents(raw)
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0]["logsource"]["product"], "linux")
        self.assertEqual(docs[0]["title"], "Valid Rule")

    def test_malformed_yaml_raises_error(self):
        raw = b"title: [unclosed bracket"
        with self.assertRaises(ValueError):
            sigma_check._parse_rule_documents(raw)

    def test_yaml_aliases_refused(self):
        raw = b"x: &ref 1\ny: *ref"
        with self.assertRaisesRegex(ValueError, "(YAML aliases are not allowed|YAML aliases are not accepted|Unsupported YAML syntax)"):
            sigma_check._parse_rule_documents(raw)

    def test_condition_tokens(self):
        tokens, has_them = sigma_check._condition_tokens("selection1 and not selection2")
        self.assertEqual(set(tokens), {"selection1", "selection2"})
        self.assertFalse(has_them)

    def test_condition_with_them(self):
        tokens, has_them = sigma_check._condition_tokens("all of them")
        self.assertTrue(has_them)
