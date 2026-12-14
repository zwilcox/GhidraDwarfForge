"""Keep the runtime probe sensitive to file opens and executable launches in child processes."""
from pathlib import Path
import tempfile
import unittest

from check_packaged_writer import trace_export


class TraceExportTest(unittest.TestCase):
    processes = [
        '743 execve("/jdk/bin/java", ["java"], 0x10) = 0',
        '748 execve("/ghidra/os/linux_x86_64/decompile", ["decompile"], 0x10) = 0',
    ]

    def observed(self, *lines, processes=None):
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "runtime.trace"
            trace.write_text("\n".join([*(self.processes if processes is None else processes), *lines]) + "\n")
            return trace_export(trace)

    def test_observes_the_headless_jvm_and_ghidra_decompiler(self):
        self.assertEqual(self.observed('743 openat(AT_FDCWD, "/jdk/lib/server/libjvm.so", O_RDONLY) = 3'),
            ["decompile", "java"])
        with self.assertRaisesRegex(ValueError, "did not cover"):
            self.observed(processes=self.processes[:1])

    def test_detects_tool_launch_by_either_exec_call(self):
        for line in ('751 execve("/usr/bin/lld-link-18", ["lld-link-18"], 0x20) = 0',
                     '751 execveat(AT_FDCWD, "/usr/bin/llvm-pdbutil", ["llvm-pdbutil"], 0x20, 0) = 0'):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "attempted to run"):
                self.observed(line)

    def test_detects_open_attempts_for_each_library(self):
        for syscall, library in (("open", "libdwarfp.so.0"), ("openat", "libLLVM-18.so.1"),
                                 ("openat2", "libclang-cpp.so.18.1")):
            args = "" if syscall == "open" else "AT_FDCWD, "
            line = f'754 {syscall}({args}"/usr/lib/{library}", O_RDONLY) = -1 ENOENT'
            with self.subTest(library=library), self.assertRaisesRegex(ValueError, "tried to open"):
                self.observed(line)


if __name__ == "__main__":
    unittest.main()
