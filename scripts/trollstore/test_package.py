#!/usr/bin/env python3
"""Offline contract for package.py. The runner simulates codesign and lipo only."""
import hashlib
import json
from unittest import mock
import plistlib
from pathlib import Path
import tempfile
import unittest
import zipfile
import package as pkg

class PackagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.app = root / 'Minis.app'
        self.out = root / 'output'
        self.out.mkdir()
        self.signatures = {}
        self.binary = b'\xcf\xfa\xed\xfe' + b'mock'
        def bundle(d, bid):
            d.mkdir(parents=True)
            (d/'Info.plist').write_bytes(plistlib.dumps(dict(CFBundleIdentifier=bid,CFBundleExecutable=d.stem)))
            (d/d.stem).write_bytes(self.binary)
            (d/d.stem).chmod(0o755)
        bundle(self.app, pkg.APP_BUNDLE_ID)
        for bid in pkg.EXPECTED_EXTENSION_IDS:
            bundle(self.app/'PlugIns'/(bid.split('.')[-1]+'.appex'), bid)
        bundle(self.app/'Frameworks'/'Sound.framework','example.Sound')
        (self.app/'Frameworks'/'test.dylib').write_bytes(self.binary)
        (self.app/'Resource.bundle').mkdir()
        self.arch = b'arm64'

    def runner(self, args):
        path = Path(args[-1])
        if args[0] == pkg.LIPO: return pkg.CommandResult(0,self.arch)
        if args[0] == pkg.OTOOL:
            kind = 'DYLIB' if path.suffix == '.dylib' or path.parent.suffix == '.framework' else getattr(self, 'kind', 'EXECUTE')
            return pkg.CommandResult(0, f"MH_MAGIC_64 ARM64 ALL 0x00 {kind} 32 100 0\nLoad command 0\n cmd LC_BUILD_VERSION\n platform {getattr(self, 'platform', 'IOS')}\n".encode())
        self.assertEqual(args[0], pkg.CODESIGN)
        if '--sign' in args:
            self.assertEqual(args[args.index('--sign')+1], '-')
            self.assertNotIn(path, self.signatures)
            self.signatures[path] = Path(args[args.index('--entitlements')+1]).read_bytes() if '--entitlements' in args else b''
        if '--display' in args:
            return pkg.CommandResult(0, self.signatures[path] if '--entitlements' in args else b'Signature=adhoc\n')
        return pkg.CommandResult(0)

    def build(self):
        return pkg.create_package(self.app, self.out, source_commit='1'*40, runner=self.runner)

    def test_tree_and_receipt(self):
        result = self.build()
        units = list(self.signatures)
        self.assertEqual(len(units),6)
        self.assertEqual(units[-1].name,'Minis.app')
        self.assertEqual(sum(bool(x) for x in self.signatures.values()),4)
        self.assertFalse(any(u.name=='Sound' for u in units))
        self.assertNotIn('MinisSigningProfile',pkg._read_plist(self.app/'Info.plist'))
        for ent in result['entitlements_by_bundle_id'].values():
            self.assertEqual(ent['com.apple.security.application-groups'],[pkg.APP_GROUP_ID])
            self.assertFalse(any('icloud' in k or 'ubiquity' in k or 'aps-environment' in k for k in ent))
        ipa = self.out / result['artifact']
        self.assertEqual(hashlib.sha256(ipa.read_bytes()).hexdigest(),result['sha256'])
        with zipfile.ZipFile(ipa) as z:
            self.assertIsNone(z.testzip())
            info = plistlib.loads(z.read('Payload/Minis.app/Info.plist'))
            self.assertEqual(info['MinisSourceCommit'],'1'*40)
            self.assertEqual(info['MinisSigningProfile'],'trollstore')
        with self.assertRaises(pkg.PackageError): self.build()

    def test_wrong_architecture(self):
        self.arch=b'x86_64'
        with self.assertRaises(pkg.PackageError): self.build()
        self.assertFalse(self.signatures)

    def test_missing_executable(self):
        (self.app/'Minis').write_bytes(b'bad')
        with self.assertRaises(pkg.PackageError): self.build()

    def test_wrong_group(self):
        with self.assertRaises(pkg.PackageError): pkg._sanitize_entitlements({'com.apple.security.application-groups':['group.other']},'fake')

    def test_unexpected_grants(self):
        for key in ['dynamic-codesigning','com.apple.private.test','com.apple.security.cs.allow-jit']:
            with self.assertRaises(pkg.PackageError): pkg._sanitize_entitlements({'com.apple.security.application-groups':[pkg.APP_GROUP_ID],key:True},'fake')

    def test_reject_device_mismatches(self):
        for field, value in [('arch', b'arm64 x86_64'), ('platform', 'IOSSIMULATOR'), ('kind', 'DYLIB')]:
            with self.subTest(field=field), mock.patch.object(self, field, value, create=True):
                with self.assertRaises(pkg.PackageError): self.build()
                self.assertFalse(self.signatures)
        (self.app / 'Minis').chmod(0o644)
        with self.assertRaises(pkg.PackageError): self.build()
        self.assertFalse(self.signatures)

    def test_build_receipt(self):
        info = self.app / 'Info.plist'
        info.write_bytes(plistlib.dumps(dict(pkg._read_plist(info), CFBundleShortVersionString='1.17', CFBundleVersion='7')))
        file = self.out.parent / 'build.json'
        receipt = dict(marketing_version='1.17', build_number='7', source_commit='1'*40, unsigned_tree_sha256=pkg.tree_digest(self.app))
        with mock.patch.dict(pkg.os.environ, GITHUB_RUN_NUMBER='7'):
            def create():
                return pkg.create_package(self.app, self.out, source_commit='1'*40, runner=self.runner, build_receipt=file)
            for key in receipt:
                file.write_text(json.dumps(dict(receipt, **{key: 'incorrect'})))
                with self.assertRaises(pkg.PackageError): create()
            self.assertFalse(self.signatures)
            file.write_text(json.dumps(receipt))
            self.assertEqual(create()['build_receipt'], receipt)

    def test_omitted_archive_binary(self):
        original = pkg._zip_app
        def omit(app, ipa):
            (app/'Minis').unlink()
            original(app, ipa)
        with mock.patch.object(pkg, '_zip_app', omit), self.assertRaisesRegex(pkg.PackageError, 'IPA members'):
            self.build()
        self.assertFalse(list(self.out.iterdir()))

    def test_failed_verification(self):
        original = self.runner
        def runner(args):
            if '--deep' in args: return pkg.CommandResult(1, stderr=b'failed')
            return original(args)
        self.runner = runner
        with self.assertRaises(pkg.PackageError): self.build()
        self.assertFalse(list(self.out.iterdir()))

    def test_mismatched_signature(self):
        original = self.runner
        def runner(args):
            if '--display' in args and '--entitlements' in args:
                return pkg.CommandResult(0, plistlib.dumps({}))
            return original(args)
        self.runner = runner
        with self.assertRaises(pkg.PackageError): self.build()
        self.assertFalse(list(self.out.iterdir()))

    def test_non_adhoc_signature(self):
        original = self.runner
        def runner(args):
            if '--display' in args and '--entitlements' not in args:
                return pkg.CommandResult(0, stderr=b'Signature size=100\n')
            return original(args)
        self.runner = runner
        with self.assertRaisesRegex(pkg.PackageError, 'ad-hoc'): self.build()
        self.assertFalse(list(self.out.iterdir()))

    def test_duplicate_extension_id(self):
        first, second, _ = list((self.app/'PlugIns').iterdir())
        info = pkg._read_plist(first/'Info.plist')
        info['CFBundleIdentifier'] = pkg._read_plist(second/'Info.plist')['CFBundleIdentifier']
        (first/'Info.plist').write_bytes(plistlib.dumps(info))
        with self.assertRaises(pkg.PackageError): self.build()
        self.assertFalse(self.signatures)

    def test_publication_rollback(self):
        original = pkg.os.link
        def publish(source, destination):
            if destination.name == 'SHA256SUMS.txt': raise OSError('mock failure')
            original(source, destination)
        with mock.patch.object(pkg.os, 'link', publish), self.assertRaises(pkg.PackageError):
            self.build()
        self.assertFalse(list(self.out.iterdir()))

    def test_reviewed_grants(self):
        for target in [pkg.APP_BUNDLE_ID, *pkg.EXPECTED_EXTENSION_IDS]:
            with self.assertRaises(pkg.PackageError):
                pkg._sanitize_entitlements({'com.apple.security.application-groups':[pkg.APP_GROUP_ID], 'new.permission':True}, target)

    def test_nested_signing_order(self):
        ext = next((self.app/'PlugIns').iterdir())
        nested = ext/'Frameworks'/'Deep.framework'
        nested.mkdir(parents=True)
        (nested/'Info.plist').write_bytes(plistlib.dumps(dict(CFBundleExecutable='Deep')))
        (nested/'Deep').write_bytes(self.binary)
        (nested/'Deep').chmod(0o755)
        self.build()
        names = [f.name for f in self.signatures]
        self.assertLess(names.index('Deep.framework'), names.index(ext.name))
        for line in (self.out/'SHA256SUMS.txt').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((self.out/name).read_bytes()).hexdigest(), digest)

    def test_workflow_pins_arm_xcode_and_scopes_llvm(self):
        workflow = (pkg.PROJECT_ROOT/'.github/workflows/astra-trollstore.yml').read_text()
        self.assertIn('    runs-on: xcode-27', workflow)
        self.assertNotIn('macos-15-intel', workflow)
        steps = workflow.split('\n      - ')
        toolchain = next(s for s in steps if s.startswith('name: Configure Apple toolchain'))
        prerequisites = next(s for s in steps if s.startswith('name: Native prerequisites'))
        guest = next(s for s in steps if s.startswith('name: Build iSH and Alpine'))
        self.assertIn('test "$host_arch" = arm64', toolchain)
        self.assertIn('/Applications/Xcode_27.1.app/Contents/Developer', toolchain)
        self.assertIn('= "Xcode 27.1"', toolchain)
        self.assertIn('sdk_version', toolchain)
        self.assertIn('actual < (27, 1)', toolchain)
        self.assertEqual(workflow.count('LLVM_FORMULA: llvm@20'), 1)
        self.assertEqual(workflow.count('LLD_FORMULA: lld@20'), 1)
        self.assertIn('brew list --versions "$LLVM_FORMULA"', prerequisites)
        self.assertIn('for formula in libarchive pkgconf "$LLD_FORMULA"; do', prerequisites)
        self.assertIn('brew install --force-bottle "$formula"', prerequisites)
        self.assertNotIn('--build-from-source libarchive', workflow)
        self.assertIn('llvm_bin="$(brew --prefix "$LLVM_FORMULA")/bin"', guest)
        self.assertIn('lld_bin="$(brew --prefix "$LLD_FORMULA")/bin"', guest)
        self.assertIn('test -x "$lld_bin/ld.lld"', guest)
        self.assertIn('export PATH="$llvm_bin:$lld_bin:$PATH" CC="$llvm_bin/clang" CXX="$llvm_bin/clang++"', guest)
        self.assertIn('minis-device-v2-${{ runner.arch }}-', workflow)
        for step in steps:
            if step != guest:
                self.assertNotIn('llvm_bin', step)
                self.assertNotIn('lld_bin', step)
                self.assertNotIn('export CC=', step)
                self.assertNotIn('export CXX=', step)

    def test_workflow_requires_delivery(self):
        workflow = (pkg.PROJECT_ROOT/'.github/workflows/astra-trollstore.yml').read_text()
        self.assertNotIn('scripts/test-astra.sh', workflow)
        steps = workflow.split('\n      - ')
        for token in ['scripts/trollstore/test_package.py', 'scripts/trollstore/package.py']:
            matches = [step for step in steps if token in step]
            self.assertEqual(len(matches), 1, token)
            self.assertNotIn('\n        if:', matches[0], token)
        uploads = [step for step in steps if 'actions/upload-artifact@' in step]
        self.assertEqual(len(uploads), 3)
        diagnostics = next(step for step in uploads if 'native-diagnostics' in step)
        xcode_diagnostics = next(step for step in uploads if 'xcode-diagnostics' in step)
        delivery = next(step for step in uploads if '/delivery/' in step)
        self.assertIn('if: always()', diagnostics)
        self.assertIn('build-ish.log', diagnostics)
        self.assertIn('if: always()', xcode_diagnostics)
        self.assertIn('build.log', xcode_diagnostics)
        self.assertIn('/tests-build.log', xcode_diagnostics)
        self.assertNotIn('\n        if:', delivery)
        builds = [s for s in steps if 'build-for-testing' in s]
        self.assertEqual(len(builds), 1)
        self.assertLess(steps.index(builds[0]), steps.index(xcode_diagnostics))
        self.assertLess(builds[0].index('-scheme Minis build'), builds[0].index('build-for-testing'))
        self.assertNotIn('MinisTestDD', workflow)
        self.assertIn('PersistentResponseJobStore.swift', workflow)
        for line in workflow.splitlines():
            if '$GITHUB_ENV' in line or '$GITHUB_PATH' in line:
                for forbidden in ('CC=', 'CXX=', 'llvm', 'PKG_CONFIG_PATH='):
                    self.assertNotIn(forbidden, line)
        for name in pkg.ARTIFACT_NAMES:
            self.assertIn('/delivery/' + name, delivery)
        self.assertIn('if-no-files-found: error', delivery)
        self.assertIn('shasum -a 256 -c SHA256SUMS.txt', workflow)
        self.assertIn('--build-receipt ', workflow)

    def test_ci_requires_build_receipt(self):
        with mock.patch.object(pkg.os, 'environ', {'GITHUB_ACTIONS':'true'}), mock.patch.object(pkg, '_commit_value', return_value='1'*40):
            with self.assertRaisesRegex(pkg.PackageError, 'CI requires'):
                pkg.create_package(self.app, self.out, runner=self.runner)
        self.assertFalse(self.signatures)

    def test_mismatched_archive_bytes(self):
        original = pkg._zip_app
        def alter(app, ipa):
            (app/'Minis').write_bytes(b'changed')
            original(app, ipa)
        with mock.patch.object(pkg, '_zip_app', alter), self.assertRaisesRegex(pkg.PackageError, 'IPA member differs'):
            self.build()
        self.assertFalse(list(self.out.iterdir()))

if __name__=='__main__':unittest.main(verbosity=2)
