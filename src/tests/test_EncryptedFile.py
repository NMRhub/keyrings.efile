import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from unittest import TestCase, mock

from Crypto.Cipher import AES
from keyring import errors

from keyrings.efile import EncryptedFile, encryptedfile, legacy, storage


class StorageTestCase(TestCase):
    """Use temporary directories instead of actual password storage"""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.dir = self.tmp / 'store'
        self.old = self.tmp / 'old'
        for patch in (mock.patch.dict(os.environ, {storage.DIR_ENV: str(self.dir)}),
                      mock.patch.object(legacy, 'LEGACY_DIR', str(self.old))):
            patch.start()
            self.addCleanup(patch.stop)


class TestEncryptedFile(StorageTestCase):

    def setUp(self) -> None:
        super().setUp()
        self.ef = EncryptedFile()
        self.ef.set_password('a', 'b', 'c')
        self.data = self.dir / 'data.json'

    def test_get_password(self):
        self.assertEqual(self.ef.get_password('a', 'b'), 'c')
        self.assertEqual(EncryptedFile().get_password('a', 'b'), 'c')

    def test_delete(self):
        self.ef.delete_password('a', 'b')
        self.assertIsNone(self.ef.get_password('a', 'b'))
        self.assertEqual(EncryptedFile().list_entries(), [])
        self.ef.delete_password('a', 'b')

    def test_modes(self):
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.data.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.dir / 'key').stat().st_mode), 0o400)
        # filelock may or may not remove lock file
        self.assertEqual(set(os.listdir(self.dir)) - {'lock'}, {'data.json', 'key'})

    def test_names(self):
        names = ['https://a', 'https://b', 'Prod', 'prod', 'x = y', 's]\n[root]\nz', 'DEFAULT', '', '%(a)s', '\u00e9']
        # keyring has deprecated empty user names
        expected = {(s, u): f"pw {i} {j}" for i, s in enumerate(names) for j, u in enumerate(names) if u}
        for (service, user), pw in expected.items():
            self.ef.set_password(service, user, pw)
        fresh = EncryptedFile()
        for (service, user), pw in expected.items():
            self.assertEqual(fresh.get_password(service, user), pw)
        self.assertEqual(fresh.list_entries(), sorted([*expected, ('a', 'b')]))

    def test_password_values(self):
        for pw in ('', 'a' * 252, 'a' * 253, 'a' * 5000, '\u00e9\u4e2d\n\0'):
            self.ef.set_password('s', 'u', pw)
            self.assertEqual(EncryptedFile().get_password('s', 'u'), pw)

    def test_same_password_differs(self):
        values = set()
        for _ in range(20):
            self.ef.set_password('a', 'b', 'c')
            values.add(json.loads(self.data.read_text())['entries']['b']['a'][:20])
        self.assertEqual(len(values), 20)

    def test_tampering(self):
        content = json.loads(self.data.read_text())
        value = content['entries']['b']['a']
        flipped = value[:-1] + ('0' if value[-1] != '0' else '1')
        # modified, truncated, not hex, and unknown format
        for bad in (flipped, value[:20], value[:4], 'v3:zz', 'v2:00', '00'):
            content['entries']['b']['a'] = bad
            self.data.write_text(json.dumps(content))
            with self.assertRaises(errors.KeyringError):
                EncryptedFile().get_password('a', 'b')
        EncryptedFile().delete_password('a', 'b')
        self.assertEqual(EncryptedFile().list_entries(), [])

    def test_moved_entry(self):
        content = json.loads(self.data.read_text())
        content['entries']['b']['other'] = content['entries']['b']['a']
        self.data.write_text(json.dumps(content))
        with self.assertRaises(errors.KeyringError):
            EncryptedFile().get_password('other', 'b')

    def test_corrupt_data(self):
        for bad in ('', '[]', '{}', '{"entries": {"b": 1}, "superseded": {}}'):
            self.data.write_text(bad)
            with self.assertRaises(errors.KeyringError):
                EncryptedFile().get_password('a', 'b')

    def test_default_location(self):
        with mock.patch.dict(os.environ, {storage.DIR_ENV: ''}):
            with mock.patch.object(storage.os, 'geteuid', return_value=1234):
                self.assertEqual(storage.storage_dir(), '/var/tmp/.efilepassword-1234')
            with mock.patch.object(storage.os, 'geteuid', return_value=0):
                self.assertEqual(storage.storage_dir(), '/var/lib/keyrings-efile')

    def test_unsafe_directory(self):
        self.dir.chmod(0o755)
        with self.assertRaises(storage.UnsafeStorageError):
            EncryptedFile().get_password('a', 'b')
        self.dir.chmod(0o700)
        moved = self.tmp / 'moved'
        self.dir.rename(moved)
        self.dir.symlink_to(moved)
        with self.assertRaises(storage.UnsafeStorageError):
            EncryptedFile().get_password('a', 'b')

    def test_other_owner(self):
        with mock.patch.object(storage.os, 'geteuid', return_value=os.geteuid() + 1):
            with self.assertRaises(storage.UnsafeStorageError):
                storage.ensure_private_dir(str(self.dir))
            with self.assertRaises(storage.UnsafeStorageError):
                storage.read_owned(str(self.data))

    def test_symlink_files(self):
        target = self.tmp / 'target'
        self.data.rename(target)
        self.data.symlink_to(target)
        with self.assertRaises(storage.UnsafeStorageError):
            EncryptedFile().get_password('a', 'b')

    def test_write_replaces_symlink(self):
        target = self.tmp / 'target'
        target.write_text('original')
        link = self.dir / 'link'
        link.symlink_to(target)
        storage.atomic_write(str(link), b'new')
        self.assertEqual(target.read_text(), 'original')
        self.assertFalse(link.is_symlink())

    def test_bad_key(self):
        key = self.dir / 'key'
        key.unlink()
        key.write_bytes(b'short')
        key.chmod(0o400)
        with self.assertRaises(errors.KeyringError):
            EncryptedFile().get_password('a', 'b')

    def test_failed_write(self):
        before = self.data.read_bytes()
        with mock.patch.object(storage.os, 'replace', side_effect=OSError):
            with self.assertRaises(OSError):
                self.ef.set_password('a', 'b', 'new')
        self.assertEqual(self.data.read_bytes(), before)
        self.assertEqual(self.ef.get_password('a', 'b'), 'c')
        # filelock may or may not remove lock file
        self.assertEqual(set(os.listdir(self.dir)) - {'lock'}, {'data.json', 'key'})


class TestMachineBound(StorageTestCase):

    def test_machine_bound(self):
        EncryptedFile().set_password('a', 'b', 'c')
        with mock.patch('keyrings.efile.encryptedfile._system_uuid', return_value=b'machine'):
            self.assertEqual(EncryptedFile().get_password('a', 'b'), 'c')
            content = json.loads((self.dir / 'data.json').read_text())
            self.assertTrue(content['entries']['b']['a'].startswith('v3m:'))
            self.assertEqual(EncryptedFile().get_password('a', 'b'), 'c')
        with mock.patch('keyrings.efile.encryptedfile._system_uuid', return_value=None):
            with self.assertRaises(errors.KeyringError):
                EncryptedFile().get_password('a', 'b')

    def test_system_uuid(self):
        path = self.tmp / 'uuid'
        with mock.patch.object(encryptedfile, '_UUID_FILE', str(path)):
            with mock.patch.object(encryptedfile.os, 'geteuid', return_value=0):
                path.write_text('4C4C4544-0051-3510-8052-B4C04F4A4D32\n')
                upper = encryptedfile._system_uuid()
                self.assertEqual(len(upper), 16)
                path.write_text(path.read_text().lower())
                self.assertEqual(encryptedfile._system_uuid(), upper)
                for bad in ('', 'Not Settable', '0' * 32, 'f' * 32):
                    path.write_text(bad)
                    with self.assertLogs('keyrings.efile', 'WARNING'):
                        self.assertIsNone(encryptedfile._system_uuid())
            with mock.patch.object(encryptedfile.os, 'geteuid', return_value=1000):
                self.assertIsNone(encryptedfile._system_uuid())


class TestLegacy(StorageTestCase):
    """Passwords in format used before 5.0"""
    KEY = bytes(range(32))
    MACHINE = b'machine'

    @staticmethod
    def old_cipher(key: bytes, pw: str) -> str:
        plain = f"005xxxxx{len(pw):03d}{pw}".ljust(256, 'y')
        return AES.new(key, AES.MODE_CFB, legacy._IV).encrypt(plain.encode()).hex()

    def setUp(self) -> None:
        super().setUp()
        self.old.mkdir()
        # shared directory could be writable by anyone
        self.old.chmod(0o777)
        self.old_key = self.old / f"key{os.getuid()}"
        self.old_data = self.old / f"data{os.getuid()}"
        self.old_key.write_bytes(self.KEY)
        self.old_key.chmod(0o400)
        v1 = self.old_cipher(self.KEY, 'hunter2')
        v2 = self.old_cipher(hashlib.sha256(self.KEY + self.MACHINE).digest(), 'rootpw')
        self.old_data.write_text(f"[bob]\nsvc = {v1}\nbound = v2:{v2}\nbad = 1234\n"
                                 f"https://a = {v1}\nhttps://b = {v1}\n")
        self.old_data.chmod(0o600)
        self.before = self.old_data.read_bytes()
        # tests don't depend on whether they are run by root
        for patch in (mock.patch.object(encryptedfile, '_system_uuid', return_value=None),
                      mock.patch.object(legacy, '_DMI_FILE', str(self.tmp / 'dmi'))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_read(self):
        # other entries in new format don't prevent use of old format
        EncryptedFile().set_password('new', 'bob', 'x')
        # names were not case sensitive
        for service in ('svc', 'Svc'):
            self.assertEqual(EncryptedFile().get_password(service, 'bob'), 'hunter2')
        self.assertEqual(self.old_data.read_bytes(), self.before)
        # new format copies are used when old files are gone
        self.old_data.unlink()
        for service in ('svc', 'Svc'):
            self.assertEqual(EncryptedFile().get_password(service, 'bob'), 'hunter2')

    def test_machine_bound(self):
        with self.assertRaises(errors.KeyringError):
            EncryptedFile().get_password('bound', 'bob')
        (self.tmp / 'dmi').write_bytes(self.MACHINE)
        self.assertEqual(EncryptedFile().get_password('bound', 'bob'), 'rootpw')

    def test_convert(self):
        EncryptedFile().set_password('other', 'bob', 'x')
        results = {service: result for service, _, result in EncryptedFile().convert_entries()}
        self.assertEqual(results['svc'], 'converted')
        self.assertTrue(results['bad'].startswith('failed'))
        self.assertTrue(results['bound'].startswith('failed'))
        (self.tmp / 'dmi').write_bytes(self.MACHINE)
        results = {service: result for service, _, result in EncryptedFile().convert_entries()}
        self.assertEqual(results['svc'], 'already converted')
        self.assertEqual(results['bound'], 'converted')
        self.assertEqual(self.old_data.read_bytes(), self.before)
        # not case sensitive, and old files not required
        self.old_data.unlink()
        self.assertEqual(EncryptedFile().get_password('SVC', 'bob'), 'hunter2')
        self.assertEqual(EncryptedFile().get_password('bound', 'bob'), 'rootpw')
        # setting or deleting any variation of name replaces converted entry
        ef = EncryptedFile()
        self.assertEqual(ef.get_password('svc', 'bob'), 'hunter2')
        ef.set_password('Svc', 'bob', 'new')
        self.assertIsNone(ef.get_password('svc', 'bob'))
        self.assertEqual(ef.get_password('Svc', 'bob'), 'new')

    def test_convert_superseded(self):
        EncryptedFile().delete_password('svc', 'bob')
        self.assertIn(('svc', 'bob', 'superseded'), EncryptedFile().convert_entries())
        self.assertIsNone(EncryptedFile().get_password('svc', 'bob'))

    def test_undecryptable(self):
        with self.assertRaises(errors.KeyringError):
            EncryptedFile().get_password('bad', 'bob')

    def test_list(self):
        expected = [('bad', 'bob'), ('bound', 'bob'), ('svc', 'bob')]
        self.assertEqual(EncryptedFile().list_entries(), expected)
        EncryptedFile().get_password('svc', 'bob')
        self.assertEqual(EncryptedFile().list_entries(), expected)

    def test_delete(self):
        EncryptedFile().delete_password('Svc', 'bob')
        for service in ('svc', 'Svc'):
            self.assertIsNone(EncryptedFile().get_password(service, 'bob'))
        self.assertNotIn(('svc', 'bob'), EncryptedFile().list_entries())

    def test_set(self):
        """old password is not used after being replaced"""
        EncryptedFile().set_password('svc', 'bob', 'new')
        self.assertEqual(EncryptedFile().get_password('svc', 'bob'), 'new')
        self.assertIsNone(EncryptedFile().get_password('Svc', 'bob'))
        EncryptedFile().delete_password('svc', 'bob')
        self.assertIsNone(EncryptedFile().get_password('svc', 'bob'))

    def test_planted_files_ignored(self):
        for path in (self.old_key, self.old_data):
            original = stat.S_IMODE(path.stat().st_mode)
            path.chmod(0o666)
            with self.assertLogs('keyrings.efile', 'WARNING'):
                self.assertIsNone(EncryptedFile().get_password('svc', 'bob'))
            path.chmod(original)
        target = self.tmp / 'target'
        self.old_data.rename(target)
        self.old_data.symlink_to(target)
        with self.assertLogs('keyrings.efile', 'WARNING'):
            self.assertIsNone(EncryptedFile().get_password('svc', 'bob'))
