"""Exercise packaging rules on in-memory archives, including Java/Mach-O shared magic."""
import io
from pathlib import Path
import runpy
import unittest
from zipfile import ZipFile

checker = runpy.run_path(str(Path(__file__).with_name('check-release-contents.py')))


def archive(members):
    data = io.BytesIO()
    with ZipFile(data, 'w') as result:
        for name, content in members.items():
            result.writestr(name, content)
    return data.getvalue()


class ReleaseContentsTest(unittest.TestCase):
    def inspect(self, name, content):
        with ZipFile(io.BytesIO(archive({name: content}))) as distribution:
            checker['inspect'](distribution, 'fixture')

    def test_java_class_header(self):
        self.inspect('Runtime.class', bytes.fromhex('cafebabe00000045'))

    def test_native_payloads_in_resources(self):
        for header in (b'\x7fELF', b'MZ', b'!<arch>\n', bytes.fromhex('cffaedfe'),
                bytes.fromhex('cafebabe00000002'), bytes.fromhex('cafebabf00000002')):
            with self.subTest(header=header), self.assertRaisesRegex(ValueError, 'bundle.data/runtime.bin'):
                self.inspect('bundle.data', archive({'runtime.bin': header}))

    def test_rejects_retired_debugger_installation_components(self):
        for name in ('ghidradwarfforge/supervisor/ValidatorSupervisorMain.class',
                'ghidradwarfforge/output/AttachmentHelper.java', 'ghidradwarfforge/output/BuildIdHelper.java'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'retired debugger installation'):
                self.inspect('inner.zip', archive({name: b'fixture'}))

    def test_native_sources_and_objects(self):
        for name in ('helper.S', 'helper.cxx', 'helper.rs', 'helper.rlib', 'libhelper.so.2'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'native code'):
                self.inspect(name, b'fixture')

    def test_inline_platform_imports_in_shipped_launchers(self):
        for declaration in (b'[DllImport("kernel32.dll")]', b'[System.Runtime.InteropServices.LibraryImportAttribute("libc")]'):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, 'inline native interop'):
                self.inspect('support/launcher.ps1', declaration)
        self.inspect('support/launcher.ps1', b'Get-Item -LiteralPath $Path')

    def test_class_requires_bytecode(self):
        with self.assertRaisesRegex(ValueError, 'invalid packaged JVM class'):
            self.inspect('Runtime.class', b'uncompiled')

    def test_runtime_components_are_required(self):
        java = bytes.fromhex('cafebabe00000045')
        required = checker['REQUIRED']
        members = {name: java if name.endswith('.class') else b'notice' for name in required}
        path = 'GhidraDwarfForge/lib/GhidraDwarfForge.jar'
        checker['verify'](io.BytesIO(archive({path: archive(members)})))
        for name in required:
            incomplete = {key: value for key, value in members.items() if key != name}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'missing packaged Java runtime component'):
                checker['verify'](io.BytesIO(archive({path: archive(incomplete)})))


if __name__ == '__main__':
    unittest.main()
