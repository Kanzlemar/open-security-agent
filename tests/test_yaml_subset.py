import unittest

from open_security_agent.yaml_subset import load_all


class YamlSubsetTests(unittest.TestCase):
    def test_empty_and_comment_only_input(self):
        self.assertEqual(load_all(""), [])
        self.assertEqual(load_all("# only a comment\n"), [])

    def test_nested_mapping_and_flow_list(self):
        text = "a: 1\nb:\n  c: true\n  d: [1, two]\n"
        self.assertEqual(load_all(text), [{"a": 1, "b": {"c": True, "d": [1, "two"]}}])

    def test_sequence_of_mappings(self):
        text = "items:\n  - name: x\n    tags: [a, b]\n  - name: y\n"
        self.assertEqual(
            load_all(text),
            [{"items": [{"name": "x", "tags": ["a", "b"]}, {"name": "y"}]}],
        )

    def test_list_at_the_keys_own_column(self):
        self.assertEqual(load_all("a:\n- 1\n- 2\n"), [{"a": [1, 2]}])

    def test_flow_mapping_with_nested_flow_list(self):
        self.assertEqual(load_all("a: {x: 1, y: [2, 3]}\n"), [{"a": {"x": 1, "y": [2, 3]}}])

    def test_quoted_scalars_and_comments(self):
        text = "a: 'it''s' # trailing\n# full line\nb: \"x\\ny\"\nc: '# not a comment'\n"
        self.assertEqual(load_all(text), [{"a": "it's", "b": "x\ny", "c": "# not a comment"}])

    def test_plain_scalar_types(self):
        text = "yes_value: yes\nno_value: off\nhex: 0x10\ngrouped: 1_000\nratio: 1.5\nempty: null\ntilde: ~\n"
        self.assertEqual(
            load_all(text),
            [{"yes_value": True, "no_value": False, "hex": 16, "grouped": 1000,
              "ratio": 1.5, "empty": None, "tilde": None}],
        )

    def test_block_scalars(self):
        text = "literal: |\n  line1\n  line2\nfolded: >\n  folded\n  text\n"
        self.assertEqual(load_all(text), [{"literal": "line1\nline2\n", "folded": "folded text\n"}])

    def test_multiple_documents(self):
        self.assertEqual(load_all("---\na: 1\n---\nb: 2\n"), [{"a": 1}, {"b": 2}])

    def test_malformed_input_raises_value_error(self):
        bad = [
            "a:\n\tb: 1\n",          # tab indentation
            "a: 1\na: 2\n",          # duplicate key
            "a: 'unterminated\n",    # unterminated quote
            "a: [1, 2\n",            # unterminated flow collection
            "a: &anchor 1\n",        # anchors are outside the subset
            "a: 1\n  b: 2\n",        # mapping inside a plain scalar
        ]
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    load_all(text)


if __name__ == "__main__":
    unittest.main()
