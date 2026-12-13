import unittest

from class_cdb import compare_reference, direct_observation_call


class CodeBytes:
    def __init__(self, raw):
        self.data = raw

    def file_offset(self, address):
        if not 0 <= address < len(self.data):
            raise ValueError("instruction outside fixture")
        return address


class ClassDebuggerTest(unittest.TestCase):
    def test_active_member_must_call_the_observed_function(self):
        cases = (("x64", bytes.fromhex("e8 f3 ff ff ff"), bytes.fromhex("e9 f3 ff ff ff"), 4),
                 ("arm64", bytes.fromhex("fe ff ff 97"), bytes.fromhex("fe ff ff 17"), 4))
        for arch, call, jump, target in cases:
            with self.subTest(arch=arch):
                image = CodeBytes(bytes(12) + call)
                self.assertTrue(direct_observation_call(image, 12, target, arch))
                self.assertFalse(direct_observation_call(image, 12, target + 1, arch))
                self.assertFalse(direct_observation_call(CodeBytes(bytes(12) + jump), 12, target, arch))

    def test_reference_binds_both_stops_the_layout_and_the_debugger(self):
        result = {"pdbSha256": "forge", "imageSha256": "pe", "debuggerSha256": "cdb", "stopRva": 4096,
                  "activeMemberCallRva": 4312, "thisMatchesObject": True, "memberOffsets": {"id": 8},
                  "fields": {"id": 3}}
        reference = dict(result, pdbSha256="compiler")
        self.assertEqual(compare_reference(result, reference, "compiler")["compilerPdbSha256"], "compiler")
        for key in result:
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare_reference(result, dict(reference, **{key: None}), "compiler")
        with self.assertRaises(ValueError):
            compare_reference(reference, reference, "compiler")


if __name__ == "__main__":
    unittest.main()
