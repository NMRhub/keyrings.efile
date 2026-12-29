"""Read only support for passwords stored by versions before 5.0"""
import configparser
import hashlib
import os
import re
from typing import Dict, Optional, Tuple

from Crypto.Cipher import AES
from keyring import errors

from keyrings.efile import kef_logger
from keyrings.efile.storage import UnsafeStorageError, read_unplanted

LEGACY_DIR = '/var/tmp/.efilepassword'
_DMI_FILE = '/sys/firmware/dmi/entries/1-0/raw'
# prefix of values encrypted with key combined with DMI system information
_V2_PREFIX = 'v2:'
_VALUE = re.compile(r'(v2:)?[0-9a-f]+')
_IV = bytes.fromhex('29e09b8f983afa16caef8f24e854e36c')
_PADDED_LENGTH = 256
_DIGIT_SIZE = 3


def _decrypt(key: bytes, cipher_text: bytes) -> str:
    """decrypt value; raise ValueError if result is not well formed"""
    decoded = AES.new(key, AES.MODE_CFB, _IV).decrypt(cipher_text).decode()
    start = int(decoded[:_DIGIT_SIZE]) + _DIGIT_SIZE
    pw_start = start + _DIGIT_SIZE
    pw_end = pw_start + int(decoded[start:pw_start])
    if len(decoded) != _PADDED_LENGTH or pw_end > _PADDED_LENGTH:
        raise ValueError("decrypted value is malformed")
    return decoded[pw_start:pw_end]


def _dmi_record() -> bytes:
    """return complete DMI system information (type 1), which old root passwords are bound to"""
    try:
        with open(_DMI_FILE, 'rb') as f:
            return f.read()
    except OSError as e:
        raise errors.KeyringError(f"{_DMI_FILE} is required to decrypt old password: {e.strerror}. "
                                  f"It is readable only by root and may require 'modprobe dmi-sysfs'") from e


class LegacyStore:
    """Passwords in old format. Files are ignored if another user could have planted them.
    Service names were stored in lower case, so lookups aren't case sensitive."""

    def __init__(self):
        self._key = b''
        # {(service, user) : encrypted value}
        self.entries : Dict[Tuple[str, str], str] = {}
        uid = os.getuid()
        self.data_file = os.path.join(LEGACY_DIR, f"data{uid}")
        try:
            data = read_unplanted(self.data_file)
            self._key = read_unplanted(os.path.join(LEGACY_DIR, f"key{uid}"))
        except FileNotFoundError:
            return
        except UnsafeStorageError as e:
            kef_logger.warning(f"Ignoring old passwords: {e}")
            return
        # not strict, because earlier versions wrote duplicate options for some service names
        cfg = configparser.ConfigParser(strict=False, interpolation=None)
        try:
            cfg.read_string(data.decode())
        except (configparser.Error, UnicodeDecodeError) as e:
            kef_logger.warning(f"Ignoring old passwords, unable to parse {self.data_file}: {type(e).__name__}")
            return
        for user in cfg.sections():
            for service, value in cfg.items(user):
                # names containing delimiters were not stored correctly and result in other values
                if _VALUE.fullmatch(value):
                    self.entries[(service, user)] = value

    def get(self, service: str, user: str) -> Optional[str]:
        """Return decrypted password, or None if not stored"""
        value = self.entries.get((service.lower(), user))
        if value is None:
            return None
        key = self._key
        if value.startswith(_V2_PREFIX):
            key = hashlib.sha256(key + _dmi_record()).digest()
            value = value[len(_V2_PREFIX):]
        try:
            return _decrypt(key, bytes.fromhex(value))
        except ValueError:
            # original exception suppressed because it could include decrypted data
            raise errors.KeyringError(f"Unable to decrypt {service} {user} in {self.data_file}") from None
