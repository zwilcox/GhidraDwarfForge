import unittest

from check_pretty import inspect_output


GUID = "{01234567-89AB-CDEF-0123-456789ABCDEF}"
DUMP = f"  Age: 1\n  GUID: {GUID}\n"
PRETTY = f"Summary for fixture.pdb\n  Size: 100 bytes\n  Guid: {GUID}\n  Age: 1\n---COMPILANDS---\n---TYPES---\n"


class PrettyFixtureTests(unittest.TestCase):
    def test_structural_and_semantic_identity_and_size_must_agree(self):
        path = "pdb-names/case-0/fixture.pdb"
        self.assertEqual(inspect_output(path, 100, DUMP, PRETTY)["age"], 1)
        for invalid in (PRETTY.replace("Age: 1","Age: 2"), PRETTY.replace("01234567","01234568"),
                        PRETTY.replace("100 bytes", "10 bytes"), PRETTY + "Age: 1\n",
                        PRETTY.replace("---COMPILANDS---",""), "llvm-pdbutil: Success\n"):
            with self.subTest(output=invalid):
                with self.assertRaises(ValueError):
                    inspect_output(path, 100, DUMP, invalid)

    def test_require_recovered_type_at_a_declaration_boundary(self):
        path = "pdb-experimental/sh4/generated/legacy.pdb"
        good = PRETTY + "Classes: (Showing 2 items)struct RecoveredPairstruct Later\n"
        self.assertEqual(inspect_output(path, 100, DUMP, good)["types"], ["RecoveredPair"])
        for suffix in ("struct Other\n", "struct RecoveredPairExtra\n", "RecoveredPair\n"):
            with self.subTest(suffix=suffix):
                with self.assertRaises(ValueError):
                    inspect_output(path, 100, DUMP, PRETTY + suffix)

    def test_read_all_aggregate_and_enum_types_in_typed_fixture(self):
        path = "pdb-types/inputs/forge/types.pdb"
        good = PRETTY + "enum Color : unsigned short {\n Red = 3\n Blue = 11\n}\nstruct Chainstruct Flagsstruct Pairunion Word\n"
        self.assertEqual(inspect_output(path, 100, DUMP, good)["types"], ["Chain","Flags","Pair","Word"])
        for old,new in (("union Word","union Wrong"), ("Blue = 11","Blue = 12"), ("enum Color","class Color")):
            with self.assertRaises(ValueError):
                inspect_output(path, 100, DUMP, good.replace(old, new))


if __name__ == "__main__":
    unittest.main()
