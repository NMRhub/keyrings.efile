"""Private file storage helpers"""
import os
import stat
import tempfile

from keyring import errors

DIR_ENV = 'KEYRINGS_EFILE_DIR'
_ROOT_DIR = '/var/lib/keyrings-efile'
_GROUP_OTHER_ANY = 0o077
_GROUP_OTHER_WRITE = 0o022


class UnsafeStorageError(errors.KeyringError):
    """File or directory could be controlled or read by another user"""


def storage_dir() -> str:
    """Location of key and data files for current user"""
    override = os.environ.get(DIR_ENV)
    if override:
        return os.path.abspath(override)
    if os.geteuid() == 0:
        return _ROOT_DIR
    # Not in home directory, which may be NFS. /var/tmp is sticky, so other users can't rename or
    # replace the directory; if one of them creates it first, ensure_private_dir rejects it.
    return f"/var/tmp/.efilepassword-{os.geteuid()}"


def ensure_private_dir(path: str) -> None:
    """Create directory if necessary; raise unless it is accessible only by current user"""
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        info = os.lstat(path)  # lstat, so a symlink is rejected
    except OSError as e:
        raise errors.KeyringError(f"Unable to create {path}: {e}. Set {DIR_ENV} to use another directory") from e
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafeStorageError(f"{path} is not a directory")
    if info.st_uid != os.geteuid():
        raise UnsafeStorageError(f"{path} is owned by uid {info.st_uid}, not current user {os.geteuid()}")
    if info.st_mode & _GROUP_OTHER_ANY:
        raise UnsafeStorageError(f"{path} is accessible by other users, mode must be 0700")


def read_owned(path: str, forbidden: int = _GROUP_OTHER_ANY) -> bytes:
    """Read regular file owned by current user, without following symlinks.
    @param forbidden: permission bits which must not be set
    @raise FileNotFoundError if file does not exist
    """
    try:
        # O_NONBLOCK so a FIFO can't hang the open
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise
    except OSError as e:
        raise UnsafeStorageError(f"Unable to safely open {path}: {e}") from e
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise UnsafeStorageError(f"{path} is not a regular file")
        if info.st_uid != os.geteuid():
            raise UnsafeStorageError(f"{path} is owned by uid {info.st_uid}, not current user {os.geteuid()}")
        if info.st_mode & forbidden:
            raise UnsafeStorageError(f"{path} has unsafe mode {stat.S_IMODE(info.st_mode):04o}")
        return f.read()


def read_unplanted(path: str) -> bytes:
    """Read file which other users may be able to read, but could not have written.
    Safe in a directory controlled by another user, who can't create files owned by current user."""
    return read_owned(path, forbidden=_GROUP_OTHER_WRITE)


def atomic_write(path: str, content: bytes, mode: int = 0o600) -> None:
    """Write to new, unpredictably named file and rename, so readers never see a partial file"""
    # mkstemp uses O_EXCL | O_NOFOLLOW and mode 0600
    fd, tmp_file = tempfile.mkstemp(prefix='.tmp', dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp_file, path)
    except BaseException:
        if os.path.exists(tmp_file):
            os.unlink(tmp_file)
        raise
