import contextlib
import importlib.util
import io
from pathlib import Path
import plistlib
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('package_local', Path(__file__).parents[1] / 'package-local.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PackageTests(unittest.TestCase):
    def test_configuration_and_executable_are_preserved(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as directory:
            root = Path(directory).resolve()
            assert root.is_relative_to(Path(__file__).resolve().parent)
            source, output, config = root / 'source.ipa', root / 'ready.ipa', root / 'config.h'
            config.write_text('#define RRC_GOOGLE_CLIENT_ID "test-client"\n'
                              '#define RRC_GOOGLE_CLIENT_SECRET "test-secret"\n'
                              '#define RRC_TRUST_ROOT  "' + 'ab' * 32 + '"\n'
                              '#define RRC_TRUST_OWNER "' + 'cd' * 32 + '"\n')
            executable = zipfile.ZipInfo('Payload/RRC.app/RRC')
            executable.external_attr = 0o100755 << 16
            with zipfile.ZipFile(source, 'w') as archive:
                archive.writestr('Payload/RRC.app/Info.plist', plistlib.dumps({'CFBundleIdentifier': 'com.ruoruo.rrc'}))
                archive.writestr(executable, b'unchanged-executable')
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                module.package(source, output, config)
            self.assertNotIn('test-secret', captured.getvalue())
            self.assertNotIn('test-client', captured.getvalue())
            self.assertNotIn('abab', captured.getvalue())
            with zipfile.ZipFile(output) as archive:
                plist = plistlib.loads(archive.read('Payload/RRC.app/Info.plist'))
                self.assertEqual(plist['RRCGoogleClientID'], 'test-client')
                self.assertEqual(plist['RRCGoogleClientSecret'], 'test-secret')
                self.assertEqual(plist['RRCTrustRoot'], 'ab' * 32)
                self.assertEqual(plist['RRCTrustOwner'], 'cd' * 32)
                self.assertEqual(plist['CFBundleIdentifier'], 'com.ruoruo.rrc')
                self.assertEqual(archive.read(executable.filename), b'unchanged-executable')
                self.assertEqual(archive.getinfo(executable.filename).external_attr, executable.external_attr)
            self.assertFalse(output.with_suffix('.ipa.partial').exists())
            with zipfile.ZipFile(source) as original:
                self.assertNotIn('RRCGoogleClientID', plistlib.loads(original.read('Payload/RRC.app/Info.plist')))

    def test_missing_configuration_does_not_create_an_output(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as directory:
            root = Path(directory).resolve()
            assert root.is_relative_to(Path(__file__).resolve().parent)
            config = root / 'config.h'
            config.write_text('#define RRC_GOOGLE_CLIENT_ID "test-client"\n')
            with self.assertRaises(ValueError):
                module.package(root / 'source.ipa', root / 'output.ipa', config)
            self.assertFalse((root / 'output.ipa').exists())


if __name__ == '__main__':
    unittest.main()
