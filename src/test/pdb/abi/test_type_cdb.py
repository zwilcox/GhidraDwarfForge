import unittest

import type_cdb as cdb
from check_numeric_types import indirect_formal_positions


class WindowsTypeTranscriptTest(unittest.TestCase):
    def test_match_argument_types_in_order_at_live_address(self):
        sample = ["prv func   00000001`40001020   42 types!curated_score (struct Chain *, unsigned short)"]
        self.assertEqual(cdb.prototype(sample, "curated_score", 2, 0x140001020), ["struct Chain *", "unsigned short"])
        self.assertRaises(ValueError, cdb.prototype, sample, "curated_score", 2, 0x140001021)
        self.assertRaises(ValueError, cdb.prototype, sample, "curated_score", 3, 0x140001020)
        self.assertRaises(ValueError, cdb.prototype, sample * 2, "curated_score", 2, 0x140001020)
        self.assertRaises(ValueError, cdb.prototype, [sample[0].replace("unsigned short", "<no type>")],
            "curated_score", 2, 0x140001020)
        self.assertRaises(ValueError, cdb.prototype, ["prv func   00000001`40001020  3 types!variadic_probe (int, double)"],
            "variadic_probe", 2, 0x140001020)

    def test_recursive_member_is_not_another_type_header(self):
        expected = {"size": 8, "fields": {"next": {"offset": 0}}}
        lines = ["struct Chain, 1 elements, 0x8 bytes", "   +0x000 next : Ptr64 to struct Chain, 1 elements, 0x8 bytes"]
        self.assertEqual(cdb.layout(lines, "Chain", expected)["size"], 8)
        self.assertRaises(ValueError, cdb.layout, lines + [lines[0]], "Chain", expected)

    def test_variadic_function_has_one_fixed_integer_argument(self):
        for display in ("int", "int, ..."):
            row = f"prv func 00000001`40001020 3 types!variadic_probe ({display})"
            self.assertEqual(cdb.prototype([row], "variadic_probe", 2, 0x140001020), display.split(", "))
        for display in ("", "double", "int, int", "int, ..., int"):
            row = f"prv func 00000001`40001020 3 types!variadic_probe ({display})"
            self.assertRaises(ValueError,cdb.prototype,[row],"variadic_probe",2,0x140001020)

    def test_abi_reference_is_limited_to_the_measured_aggregate_formal(self):
        import struct
        from check_numeric_types import formal_type
        pair = (0x1505, bytes(16) + struct.pack("<H",16) + b"Pair\x00")
        def observed(owner, name, attr):
            table = {0x1000:pair, 0x1001:(0x1002,struct.pack("<II",0x1000,attr))}
            return formal_type(table,0x1001,owner,name)
        self.assertEqual("Pair", observed("transform","input",0x2002c))
        self.assertRaises(ValueError,observed,"mixed","third",0x2002c)
        self.assertRaises(ValueError,observed,"transform","input",0x602c)
        self.assertRaises(ValueError,observed,"copy_odd","input",0x602c)
        self.assertEqual("*Pair",observed("transform","input",0x1000c))

    def test_only_an_observed_formal_reference_explains_a_displayed_pointer(self):
        shown = {"transform": ["struct Pair *", "int"], "score": ["struct Chain *", "unsigned short"]}
        carriers = {"transform": {"0": "Pair"}}
        declared = cdb.declared_arguments(shown, carriers)
        self.assertEqual(declared["transform"], ["struct Pair", "int"])
        self.assertEqual(declared["score"], shown["score"])
        self.assertEqual(cdb.declared_arguments(shown, {}), shown)
        self.assertRaises(ValueError, cdb.declared_arguments, {"transform": ["struct Pair **", "int"]}, carriers)

    def test_only_the_verified_compiler_reference_can_display_an_abi_pointer(self):
        carriers = {"compiler": {"transform": {"0": "Pair"}}, "forge": {}}
        shown = {"transform": ["struct Pair *", "int"], "score": ["struct Chain *", "unsigned short"]}
        formals = {"transform": {"0": "Pair"}}
        by_value = dict(shown, transform=["struct Pair", "int"])
        observations = {"compiler": {"prototypes": shown}, "forge": {"prototypes": by_value}}
        result = cdb.compare_declared_arguments(observations, carriers, formals)
        self.assertEqual(result["compiler"], result["forge"])
        self.assertEqual(result["forge"]["transform"], ["struct Pair", "int"])
        self.assertEqual(result["forge"]["score"], shown["score"])
        observations["forge"]["prototypes"]["score"] = ["struct Chain **", "unsigned short"]
        result = cdb.compare_declared_arguments(observations, carriers, formals)
        self.assertNotEqual(result["compiler"], result["forge"])
        observations["compiler"]["prototypes"]["transform"] = ["struct Pair **", "int"]
        self.assertRaises(ValueError, cdb.compare_declared_arguments, observations, carriers, formals)
        contradictory = {"compiler": carriers["compiler"], "forge": {"score": {"0": "Chain"}}}
        self.assertRaises(ValueError, cdb.compare_declared_arguments, observations, contradictory, formals)

    def test_windows_producer_requires_by_value_display_in_all_three_positions(self):
        compiler = {"copy_odd": ["union OddUnion", "int"], "transform": ["struct Pair", "int"],
            "aggregate_arguments": ["struct Small", "struct Triple", "int"],
            "score": ["struct Chain *", "unsigned short"]}
        forge = {"copy_odd": ["union OddUnion *", "int"], "transform": ["struct Pair *", "int"],
            "aggregate_arguments": ["struct Small", "struct Triple *", "int"],
            "score": ["struct Chain *", "unsigned short"]}
        formals = indirect_formal_positions()
        for function in formals:
            with self.subTest(function=function):
                different = {**compiler, function: forge[function]}
                observations = {"compiler": {"prototypes": compiler}, "forge": {"prototypes": different}}
                declared = cdb.compare_declared_arguments(observations, {"compiler": {}, "forge": {}}, formals)
                self.assertNotEqual(declared["compiler"], declared["forge"])
        wrong_position = {"compiler": {"aggregate_arguments": {"0": "Small"}}, "forge": {}}
        self.assertRaises(ValueError, cdb.compare_declared_arguments, observations, wrong_position, formals)

    def test_union_overlapping_fields_and_bit_storage(self):
        expected = {"size": 4, "fields": {"prefix": {"offset": 0, "bit": 0, "width": 4},
            "later": {"offset": 1, "bit": 0, "width": 2}}}
        lines = ["struct Flags, 2 elements, 0x4 bytes", "   +0x000 prefix : Pos 0, 4 Bits", "   +0x000 later : Pos 8, 2 Bits"]
        actual = cdb.layout(lines, "Flags", expected)
        self.assertEqual(actual["size"], 4)
        for bad in (lines[:-1], lines+[lines[-1]], [*lines[:-1], lines[-1].replace("Pos 8", "Pos 9")],
                [*lines[:-1], lines[-1].replace("2 Bits", "1 Bit")], [lines[0].replace("0x4", "0x8"), *lines[1:]]):
            self.assertRaises(ValueError, cdb.layout, bad, "Flags", expected)
        union = ["union Word, 2 elements, 0x4 bytes", "   +0x000 whole : Uint4B", "   +0x000 bytes : [4] UChar"]
        members = {"size":4, "fields":{"whole":{"offset":0},"bytes":{"offset":0}}}
        self.assertEqual(cdb.layout(union, "Word", members)["fields"]["bytes"], [0, "[4] UChar"])

    def test_only_complete_marker_order_counts(self):
        lines = [f"FORGE-TYPES-{key}" for key in cdb.SECTIONS]
        self.assertEqual(len(cdb.command_results("\n".join(lines))), len(lines) - 1)
        self.assertRaises(ValueError, cdb.command_results, "\n".join(lines[::-1]))
        self.assertRaises(ValueError, cdb.command_results, "\n".join(lines+[lines[1]]))
        self.assertRaises(ValueError, cdb.command_results, "\n".join(lines[:-1]))

    def test_both_enum_names_and_values_are_required(self):
        self.assertEqual(cdb.enum_values(["   Red = 0n3", "  Color::Blue = 0x0b"]), {"Red":3, "Blue":11})
        self.assertRaises(ValueError, cdb.enum_values, ["Red = 3"])
        self.assertRaises(ValueError, cdb.enum_values, ["Red = 11", "Blue = 3"])
        self.assertRaises(ValueError, cdb.enum_values, ["Red = 3", "Red = 3", "Blue = 11"])


if __name__ == "__main__":
    unittest.main()
