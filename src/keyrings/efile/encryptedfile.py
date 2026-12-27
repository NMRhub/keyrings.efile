"""Keyring backend which stores passwords, encrypted with a generated key, in a directory
private to the current user. See storage.storage_dir for location.

Files are generated automatically if they don't exist:
    key         binary key
    data.json   {"entries": {user: {service: encrypted password}},
                 "converted": {user: [service]},
                 "superseded": {user: [service]}}

Passwords stored by versions before 5.0 are read, and copied to the new format, when requested.
Those versions stored service names in lower case.
"converted" lists entries copied from the old format, which are found regardless of case.
"superseded" lists old format entries which have since been set or deleted and must no longer be used.
"""
import binascii
import hashlib
import json
import os
import secrets
import uuid
from collections import defaultdict
from typing import Optional, NamedTuple, Dict, List, Tuple

import filelock
from Crypto.Cipher import AES
from jaraco.classes import properties
from keyring import errors
from keyring.backend import KeyringBackend

from keyrings.efile import kef_logger, legacy, storage

_UUID_FILE = '/sys/class/dmi/id/product_uuid'
# prefix of encrypted values
_V3_PREFIX = 'v3:'
# prefix of values encrypted with key combined with system UUID
_V3_MACHINE_PREFIX = 'v3m:'
_KEY_SIZE = 32


class StoredData:
    """Contents of data file"""

    def __init__(self, entries: Dict[str, Dict[str, str]], converted: Dict[str, List[str]],
                 superseded: Dict[str, List[str]]):
        self.entries = entries
        self.converted = converted
        self.superseded = superseded

    @classmethod
    def from_json(cls, content: bytes) -> 'StoredData':
        """raise ValueError if content is not valid"""
        raw = json.loads(content)
        if not isinstance(raw, dict):
            raise ValueError("not a dictionary")
        sections = [raw.get(name) for name in ('entries', 'converted', 'superseded')]
        for section, value_type in zip(sections, (dict, list, list)):
            if not isinstance(section, dict) or not all(isinstance(v, value_type) for v in section.values()):
                raise ValueError("unexpected structure")
        return cls(*sections)

    def to_json(self) -> bytes:
        return json.dumps({name: {user: v for user, v in getattr(self, name).items() if v}
                           for name in ('entries', 'converted', 'superseded')}, indent=1).encode()

    def find(self, service: str, user: str) -> Optional[str]:
        """return service name entry is stored with, or None"""
        services = self.entries.get(user, {})
        if service in services:
            return service
        lower = service.lower()
        if lower in services and lower in self.converted.get(user, []):
            return lower
        return None

    def is_superseded(self, service: str, user: str) -> bool:
        return service.lower() in self.superseded.get(user, [])

    def add_converted(self, service: str, user: str, value: str) -> None:
        """add entry copied from old format"""
        self.entries.setdefault(user, {})[service] = value
        converted = self.converted.setdefault(user, [])
        if service not in converted:
            converted.append(service)

    def retire(self, service: str, user: str, old: legacy.LegacyStore) -> bool:
        """remove entry and stop using corresponding old format entry
        @return True if anything changed"""
        name = self.find(service, user)
        if name is not None:
            del self.entries[user][name]
        lower = service.lower()
        converted = self.converted.get(user, [])
        in_old = lower in converted or (lower, user) in old.entries
        if lower in converted:
            converted.remove(lower)
        if in_old and not self.is_superseded(service, user):
            self.superseded.setdefault(user, []).append(lower)
            return True
        return name is not None


def _system_uuid() -> Optional[bytes]:
    """return system UUID if running as root and available"""
    if os.geteuid() != 0:
        return None
    try:
        with open(_UUID_FILE) as f:
            value = uuid.UUID(f.read().strip())
    except (OSError, ValueError) as e:
        kef_logger.warning(f"Unable to read system UUID from {_UUID_FILE}, passwords won't be bound to "
                           f"this system: {e}")
        return None
    if value.int in (0, 2 ** 128 - 1):  # not set by manufacturer
        kef_logger.warning(f"{_UUID_FILE} is not set, passwords won't be bound to this system")
        return None
    return value.bytes


class PasswordStatus(NamedTuple):
    password : str
    cipher : str


class PasswordCipher:
    """Authenticated encryption (AES-GCM) of passwords, bound to service and user"""
    _NONCE_SIZE = 12
    _TAG_SIZE = 16
    _LENGTH_SIZE = 4
    _BLOCK = 256

    def __init__(self, key: bytes, prefix: str):
        """prefix identifies format of encrypted value"""
        self._key = key
        self.prefix = prefix

    def _cipher(self, nonce: bytes, service: str, user: str):
        cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce, mac_len=self._TAG_SIZE)
        cipher.update(json.dumps([self.prefix, service, user]).encode())
        return cipher

    def encrypt(self, service: str, user: str, pword: str) -> str:
        encoded = pword.encode()
        plain = len(encoded).to_bytes(self._LENGTH_SIZE, 'big') + encoded
        # pad to hide password length
        plain += bytes(-len(plain) % self._BLOCK)
        nonce = secrets.token_bytes(self._NONCE_SIZE)
        cipher_text, tag = self._cipher(nonce, service, user).encrypt_and_digest(plain)
        return self.prefix + (nonce + tag + cipher_text).hex()

    def decrypt(self, service: str, user: str, value: str) -> str:
        """raise ValueError if value was modified, or encrypted with other key, service or user"""
        raw = binascii.unhexlify(value[len(self.prefix):])
        tag_end = self._NONCE_SIZE + self._TAG_SIZE
        nonce, tag, cipher_text = raw[:self._NONCE_SIZE], raw[self._NONCE_SIZE:tag_end], raw[tag_end:]
        plain = self._cipher(nonce, service, user).decrypt_and_verify(cipher_text, tag)
        length = int.from_bytes(plain[:self._LENGTH_SIZE], 'big')
        return plain[self._LENGTH_SIZE:self._LENGTH_SIZE + length].decode()


class EncryptedFile(KeyringBackend) :

    def __init__(self):
        self.__name__ = 'keyrings.efile'
        super().__init__()
        # keyring constructs every installed backend, so files aren't accessed until needed
        self.directory = storage.storage_dir()
        self.data_file = os.path.join(self.directory, 'data.json')
        self.key_file = os.path.join(self.directory, 'key')
        self._lock = filelock.FileLock(os.path.join(self.directory, 'lock'), mode=0o600)
        self._pw_obj : Optional[PasswordCipher] = None
        self._machine_pw_obj : Optional[PasswordCipher] = None
        # status is an in memory cache to avoid going back to disk if password already known
        self.status : Dict[str,Dict[str, PasswordStatus]]= defaultdict(dict)  # [str][str] = PasswordStatus

    @property
    def name(self) -> str:
        return  'keyrings.efile'

    @properties.classproperty
    def priority(cls) -> int:
        return 20

    def _locked(self):
        """Return context manager holding lock, with directory verified and keys loaded"""
        storage.ensure_private_dir(self.directory)
        lock = self._lock.acquire()
        try:
            if self._pw_obj is None:
                self._load_keys()
        except BaseException:
            self._lock.release()
            raise
        return lock

    def _load_keys(self) -> None:
        """load keys, generating if necessary; caller must hold lock"""
        try:
            key = storage.read_owned(self.key_file)
        except FileNotFoundError:
            key = secrets.token_bytes(_KEY_SIZE)
            storage.atomic_write(self.key_file, key, mode=0o400)
        if len(key) != _KEY_SIZE:
            raise errors.KeyringError(f"{self.key_file} is not a valid key")
        system_uuid = _system_uuid()
        if system_uuid is not None:
            self._machine_pw_obj = PasswordCipher(hashlib.sha256(key + system_uuid).digest(), _V3_MACHINE_PREFIX)
        self._pw_obj = PasswordCipher(key, _V3_PREFIX)

    def _read(self) -> StoredData:
        """read data file; caller must hold lock"""
        try:
            return StoredData.from_json(storage.read_owned(self.data_file))
        except FileNotFoundError:
            return StoredData({}, {}, {})
        except ValueError as e:
            raise errors.KeyringError(f"{self.data_file} is corrupt") from e

    def _write(self, data: StoredData) -> None:
        """write data file; caller must hold lock"""
        storage.atomic_write(self.data_file, data.to_json())
        kef_logger.debug(f"Wrote {self.data_file}")

    def _encode(self, service: str, user: str, pw: str) -> str:
        """encrypt password, using machine bound format if available"""
        return (self._machine_pw_obj or self._pw_obj).encrypt(service, user, pw)

    def _decode(self, service: str, user: str, value: str) -> str:
        """decrypt stored value"""
        if value.startswith(_V3_MACHINE_PREFIX):
            if self._machine_pw_obj is None:
                raise errors.KeyringError(f"{service} {user} requires root access to {_UUID_FILE} to decrypt")
            pw_obj = self._machine_pw_obj
        elif value.startswith(_V3_PREFIX):
            pw_obj = self._pw_obj
        else:
            raise errors.KeyringError(f"Unknown format for {service} {user} in {self.data_file}")
        try:
            return pw_obj.decrypt(service, user, value)
        except ValueError as e:
            raise errors.KeyringError(f"Unable to decrypt {service} {user} in {self.data_file}: "
                                      f"modified or encrypted with different key") from e

    def get_password(self, service: str, user: str) -> Optional[str]:
        """Return stored password
        @param user: account name password corresponds to
        @param service: application using password
        @return existing password or None
        """
        try:
            return self.status[user][service].password
        except KeyError:
            kef_logger.debug(f"{service} {user} not in memory cache, looking up from file, reading {self.data_file}")
        with self._locked():
            data = self._read()
            name = data.find(service, user)
            if name is not None:
                value = data.entries[user][name]
                decrypted = self._decode(name, user, value)
                if self._machine_pw_obj is not None and not value.startswith(_V3_MACHINE_PREFIX):
                    kef_logger.debug(f"Rewriting {name} {user} in machine bound format")
                    value = self._encode(name, user, decrypted)
                    data.entries[user][name] = value
                    self._write(data)
            elif data.is_superseded(service, user):
                return None
            else:
                decrypted = legacy.LegacyStore().get(service, user)
                if decrypted is None:
                    return None
                kef_logger.debug(f"Converting {service} {user} from old format")
                value = self._encode(service.lower(), user, decrypted)
                data.add_converted(service.lower(), user, value)
                self._write(data)
            self.status[user][service] = PasswordStatus(decrypted, value)
            return decrypted

    def convert_entries(self) -> List[Tuple[str, str, str]]:
        """Convert all of current user's old format entries. Old files are not changed.
        @return (service, user, result) where result is 'converted', 'already converted',
        'superseded', or 'failed: ' and reason"""
        results = []
        with self._locked():
            data = self._read()
            old = legacy.LegacyStore()
            for service, user in sorted(old.entries):
                if data.is_superseded(service, user):
                    result = 'superseded'
                elif data.find(service, user) is not None:
                    result = 'already converted'
                else:
                    try:
                        value = self._encode(service, user, old.get(service, user))
                        data.add_converted(service, user, value)
                        result = 'converted'
                    except errors.KeyringError as e:
                        result = f'failed: {e}'
                results.append((service, user, result))
            if any(result == 'converted' for _, _, result in results):
                self._write(data)
        return results

    def _forget(self, service: str, user: str) -> None:
        """remove from memory cache, including names which differ only by case"""
        for name in [n for n in self.status[user] if n.lower() == service.lower()]:
            del self.status[user][name]

    def set_password(self, service: str, user: str, pw: str) -> None:
        with self._locked():
            data = self._read()
            value = self._encode(service, user, pw)
            data.retire(service, user, legacy.LegacyStore())
            data.entries.setdefault(user, {})[service] = value
            self._write(data)
            self._forget(service, user)
            self.status[user][service] = PasswordStatus(pw, value)

    def list_entries(self) -> List[Tuple[str, str]]:
        """Return sorted (service, user) pairs stored, including old format entries not yet rewritten"""
        with self._locked():
            data = self._read()
            current = {(service, user) for user, services in data.entries.items() for service in services}
            old = {(service, user) for service, user in legacy.LegacyStore().entries
                   if not data.is_superseded(service, user)}
            return sorted(current | old)

    def delete_password(self, service: str, user: str) -> None:
        # doesn't decrypt, so entries which can't be decrypted may be deleted
        try:
            with self._locked():
                data = self._read()
                if data.retire(service, user, legacy.LegacyStore()):
                    self._write(data)
                else:
                    kef_logger.debug(f"No password for {service} {user}")
                self._forget(service, user)
        except Exception as e:
            kef_logger.exception(f"delete {service} {user}")
            raise errors.PasswordDeleteError(str(e))
