import unittest

from drimt import hclparse
from drimt.yamlparse import MiniYaml, dump, load_all


class MiniYamlTest(unittest.TestCase):
    def parse(self, text):
        return MiniYaml(text).documents()

    def test_nested_maps_lists_and_lines(self):
        doc = self.parse(
            "a: 1\n"
            "b:\n"
            "  c: [x, 'y', \"z\"]\n"
            "  d:\n"
            "  - name: one  # comment\n"
            "    v: true\n"
            "  - two\n")[0]
        self.assertEqual(doc["a"], 1)
        self.assertEqual(doc["b"]["c"], ["x", "y", "z"])
        self.assertEqual(doc["b"]["d"][0], {"name": "one", "v": True})
        self.assertEqual(doc["b"]["d"][1], "two")
        self.assertEqual(doc.lines["b"], 2)
        self.assertEqual(doc["b"]["d"].lines[0], 5)

    def test_multi_document_and_block_scalars(self):
        docs = self.parse("x: 1\n---\nrun: |\n  echo a  # not a comment\n  echo b\nk: >\n  folded\n  text\n")
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[1]["run"], "echo a  # not a comment\necho b\n")
        self.assertEqual(docs[1]["k"], "folded text\n")

    def test_hash_inside_quotes_and_flow_map(self):
        doc = self.parse('p: "a#b"\nm: {k: v, n: [1, 2]}\non:\n  push:\n')[0]
        self.assertEqual(doc["p"], "a#b")
        self.assertEqual(doc["m"], {"k": "v", "n": [1, 2]})
        self.assertIn("on", doc)

    def test_cloudformation_tags_and_anchors(self):
        doc = self.parse("a: !Ref Foo\nb: !GetAtt X.Arn\nc: !Sub\n  - '${x}'\nbase: &b {k: 1}\nd:\n  <<: *b\n  e: 2\n")[0]
        self.assertEqual(doc["a"], {"Ref": "Foo"})
        self.assertEqual(doc["b"], {"Fn::GetAtt": "X.Arn"})
        self.assertEqual(doc["c"], {"Fn::Sub": ["${x}"]})
        self.assertEqual(doc["d"], {"k": 1, "e": 2})

    def test_load_all_never_raises(self):
        self.assertIsInstance(load_all(":::\n- [unbalanced"), list)

    def test_dump_round_trip(self):
        value = {"a": [{"b": 1, "c": ["x"]}], "d": "has: colon", "e": True}
        self.assertEqual(self.parse(dump(value))[0], value)


class HclTest(unittest.TestCase):
    def test_blocks_attrs_and_literals(self):
        root = hclparse.parse('''
# comment
resource "aws_security_group" "sg" {
  name = "web"   // trailing
  tags = { Name = "x", Env = "prod" }
  ingress {
    from_port   = 22
    cidr_blocks = ["0.0.0.0/0", var.extra]
    enabled     = true
  }
  policy = <<EOF
{"Action": "*"}
EOF
  desc = "brace } in ${var.s} string"
}
''')
        blk = root.blocks[0]
        self.assertEqual(blk.labels, ["aws_security_group", "sg"])
        self.assertEqual(blk.get("name"), "web")
        self.assertEqual(blk.get("tags"), {"Name": "x", "Env": "prod"})
        ing = blk.child("ingress")
        self.assertEqual(ing.get("from_port"), 22)
        self.assertEqual(ing.get("cidr_blocks"), ["0.0.0.0/0", "var.extra"])
        self.assertIs(ing.get("enabled"), True)
        self.assertEqual(ing.line_of("from_port"), 7)
        self.assertIn('"Action": "*"', blk.get("policy"))
        self.assertEqual(blk.get("desc"), "brace } in ${var.s} string")

    def test_jsonencode_kept_raw(self):
        root = hclparse.parse('resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Action = "*"\n  })\n}\n')
        self.assertIn('Action = "*"', root.blocks[0].raw("policy"))


if __name__ == "__main__":
    unittest.main()
