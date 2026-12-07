import copy
import unittest

from check_round_trip import verify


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


if __name__ == "__main__":
    unittest.main()
