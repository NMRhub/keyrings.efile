"""Convert passwords of all users, stored by versions before 5.0, to current format.

Each user's passwords are converted by a child process running as that user. Root therefore never
opens or creates files in locations users control, and the usual ownership checks apply.
"""
import argparse
import json
import logging
import os
import pwd
import re
import signal
import sys
import tempfile
from typing import Dict, List

import filelock

from keyrings.efile import EncryptedFile, kef_logger, legacy, storage
from keyrings.efile.encryptedfile import PasswordCipher
from keyrings_efile_cli.cli_util import is_root, safe_text

_TIMEOUT = 60


class _ListHandler(logging.Handler):
    """Collect messages, to be printed by parent process"""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.messages : List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


def _preload() -> None:
    """Cause libraries to load everything they need, because users may not have access to
    the directory this is installed in"""
    cipher = PasswordCipher(bytes(32), 'preload:')
    cipher.decrypt('s', 'u', cipher.encrypt('s', 'u', 'p'))
    try:
        legacy._decrypt(bytes(32), bytes(256))
    except ValueError:
        pass
    with tempfile.TemporaryDirectory() as d:
        with filelock.FileLock(os.path.join(d, 'lock')):
            pass


def _become(uid: int) -> None:
    """Permanently switch to user"""
    if uid == os.geteuid():
        return
    entry = pwd.getpwuid(uid)
    os.initgroups(entry.pw_name, entry.pw_gid)
    os.setresgid(entry.pw_gid, entry.pw_gid, entry.pw_gid)
    os.setresuid(uid, uid, uid)
    if os.getresuid() != (uid, uid, uid):
        raise RuntimeError(f"unable to switch to uid {uid}")


def _child(uid: int) -> Dict:
    handler = _ListHandler()
    kef_logger.handlers = [handler]
    kef_logger.propagate = False
    try:
        # default action terminates process, for example if user is holding lock
        signal.alarm(_TIMEOUT)
        os.chdir('/')
        _become(uid)
        return {'entries': EncryptedFile().convert_entries(), 'messages': handler.messages}
    except Exception as e:
        return {'entries': [], 'messages': [*handler.messages, f"{type(e).__name__}: {e}"]}


def convert_user(uid: int) -> Dict:
    """Convert passwords of one user in child process.
    @return dictionary with 'entries', from EncryptedFile.convert_entries, and list of problem 'messages'"""
    sys.stdout.flush()
    sys.stderr.flush()
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            os.close(read_fd)
            result = json.dumps(_child(uid))
            with os.fdopen(write_fd, 'w') as f:
                f.write(result)
            status = 0
        finally:
            os._exit(status)
    os.close(write_fd)
    with os.fdopen(read_fd) as f:
        output = f.read()
    _, wait_status = os.waitpid(pid, 0)
    if wait_status != 0:
        reason = "timed out" if os.WIFSIGNALED(wait_status) and os.WTERMSIG(wait_status) == signal.SIGALRM \
            else f"child process failed, status {wait_status}"
        return {'entries': [], 'messages': [reason]}
    return json.loads(output)


def find_users() -> Dict[int, str]:
    """Return uids which have old data files, with problem description or empty string"""
    users = {}
    try:
        names = os.listdir(legacy.LEGACY_DIR)
    except FileNotFoundError:
        return users
    for name in names:
        match = re.fullmatch(r'data(0|[1-9][0-9]*)', name)
        if match is None:
            continue
        uid = int(match.group(1))
        users[uid] = ''
        try:
            owner = os.lstat(os.path.join(legacy.LEGACY_DIR, name)).st_uid
            if owner != uid:
                users[uid] = f"{name} is owned by uid {owner}, not converted"
            else:
                pwd.getpwuid(uid)
        except KeyError:
            users[uid] = "no such user, not converted"
        except OSError as e:
            users[uid] = str(e)
    return dict(sorted(users.items()))


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return '?'


def convert_all(ef: EncryptedFile, args: argparse.Namespace) -> int:
    if not is_root():
        return 2
    if os.environ.pop(storage.DIR_ENV, None):
        print(f"Ignoring {storage.DIR_ENV}, passwords are written to default directories", file=sys.stderr)
    users = find_users()
    if not users:
        print(f"No old passwords in {legacy.LEGACY_DIR}")
        return 0
    _preload()
    failed = False
    for uid, problem in users.items():
        print(f"{safe_text(_user_name(uid))} (uid {uid})")
        result = {'entries': [], 'messages': [problem]} if problem else convert_user(uid)
        for service, user, outcome in result['entries']:
            print(f"    {safe_text(service)} {safe_text(user)}: {safe_text(outcome)}")
            failed = failed or outcome.startswith('failed')
        for message in result['messages']:
            print(f"    WARNING: {safe_text(message)}")
            failed = True
        if not result['entries'] and not result['messages']:
            print("    no passwords")
    print(f"Files in {legacy.LEGACY_DIR} were not changed")
    return 1 if failed else 0
