from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

from check_pretty import copy_compiler_pairs


class CompilerControlTests(unittest.TestCase):
    def test_reject_wrong_provenance_before_parsing_or_copying(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pe = root / "fixture.exe"
            pdb = root / "compiler.pdb"
            pe.write_bytes(b"PE under test")
            pdb.write_bytes(b"reference symbol input")
            image_sha = sha256(pe.read_bytes()).hexdigest()
            pdb_sha = sha256(pdb.read_bytes()).hexdigest()
            other = "0" * 64
            for supplied_image, supplied_pdb, forge_sha, message in (
                    (other, pdb_sha, other, "fixture evidence"),
                    (image_sha, other, other, "fixture evidence"),
                    (image_sha, pdb_sha, pdb_sha, "duplicates another fixture")):
                with self.subTest(reason=message), self.assertRaisesRegex(ValueError, message):
                    copy_compiler_pairs([("compiler.pdb", pe, pdb, supplied_image, supplied_pdb, forge_sha)],
                                        root/"output", {})
                self.assertFalse((root/"output/compiler.pdb").exists())


if __name__ == "__main__":
    unittest.main()
