import copy
import unittest

from check_round_trip import CXX_METHOD, semantic_key, verify


class ImportedSymbolsTest(unittest.TestCase):
    def test_arm64_complete_import_and_wrong_address_type_or_name(self):
        expected = {"language":"AARCH64:LE:64:v8A", "imageSha256":"12ef", "functionRva":0x1040,
                    "aggregate":"FloatPair", "size":8, "fields":{"low":0, "high":4}}
        integer = {"name":"int", "size":4}
        good = dict(expected, symbols=["cdecl_calc"], result=integer, parameters=[integer, integer],
                    fields=[{"name":"low", "offset":0, "size":4, "type":"float"},
                            {"name":"high", "offset":4, "size":4, "type":"float"}])
        baseline = verify(good, expected, ["cdecl_calc"], "arm64")
        self.assertEqual(baseline["memberTypes"], {"low":"float", "high":"float"})
        for key, replacement in (("functionRva", 0x1044), ("imageSha256", "dead"), ("symbols", ["other"]),
                                 ("parameters", [integer]), ("result", {"name":"uint", "size":4}),
                                 ("fields", [good["fields"][0], good["fields"][0]])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify(dict(good, **{key:replacement}), expected, ["cdecl_calc"], "arm64")
        for key, replacement in (("type","int"), ("offset",0), ("size",8)):
            with self.subTest(member=key), self.assertRaises(ValueError):
                damaged = copy.deepcopy(good)
                damaged["fields"][1][key] = replacement
                verify(damaged, expected, ["cdecl_calc"], "arm64")

    def test_cxx_import_keeps_the_integer_overload_and_both_member_layouts(self):
        integer = {"name": "int", "size": 4}
        expected = dict(language="AARCH64:LE:64:v8A", imageSha256="12ef", functionRva=0x11e0,
                        aggregate="Drawing", size=104, fields={"left_tag": 72, "right_tag": 76},
                        memberSizes={"left_tag": 4, "right_tag": 8}, memberTypes={"left_tag": "Tag", "right_tag": "Tag"})
        fields = [dict(name="left_tag", offset=72, size=4, type="Tag"),
                  dict(name="right_tag", offset=76, size=8, type="Tag")]
        good = dict(expected, symbols=[CXX_METHOD, "adjust"], result=integer, parameters=[integer], fields=fields)
        result = verify(good, expected, [CXX_METHOD], "cxx-arm64")
        self.assertEqual(result["fields"], [("left_tag", 72, 4), ("right_tag", 76, 8)])
        self.assertEqual(semantic_key("cxx-arm64", "compiler"), "pdb-classes/arm64/compiler/classes.pdb")
        self.assertEqual(semantic_key("cxx-arm64", "forge"), "pdb-classes/arm64/generated/classes.pdb")
        for key, replacement in (("parameters", [{"name": "double", "size": 8}]),
                                 ("symbols", ["?adjust@Drawing@shapes@@QEBANN@Z"]),
                                 ("fields", [dict(fields[0], size=8), dict(fields[1], size=4)])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify(dict(good, **{key: replacement}), expected, [CXX_METHOD], "cxx-arm64")


if __name__ == "__main__":
    unittest.main()
