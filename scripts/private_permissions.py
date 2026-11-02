"""Best-effort POSIX permission checks for operator-supplied private paths.

Checks final components and the opened token inode. They do not validate ACLs,
ancestor-directory permissions, same-user processes, or eliminate replacement
races involving the state directory or paths between checks and later writes.
"""
import os
import pathlib
import stat


def _posix():
    if os.name != "posix" or not hasattr(os, "geteuid"):
        raise ValueError("private path permission checks require POSIX; Windows is unsupported")


def _absolute(path):
    return pathlib.Path(os.path.abspath(os.fspath(path)))


def validate_private_state(state_dir, token_file):
    """Require an owned private directory and owned non-symlink token file.

    POSIX mode bits are checked only on these final components. ACLs, ancestors,
    same-UID access, and path replacement after validation are outside scope.
    """
    _posix()
    state = _absolute(state_dir)
    token = _absolute(token_file)
    uid = os.geteuid()
    try:
        directory = os.lstat(state)
        token_stat = os.lstat(token)
    except OSError as exc:
        raise ValueError("state directory and owner token must already exist") from exc
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != uid:
        raise ValueError("state directory must be a directory owned by the current user")
    if stat.S_IMODE(directory.st_mode) & 0o077:
        raise ValueError("state directory must have no group or other permissions")
    if not stat.S_ISREG(token_stat.st_mode) or token_stat.st_uid != uid:
        raise ValueError("owner token must be a regular file owned by the current user")
    if stat.S_IMODE(token_stat.st_mode) & 0o077:
        raise ValueError("owner token must have no group or other permissions")
    if stat.S_ISLNK(token_stat.st_mode):
        raise ValueError("owner token must not be a symlink")
    return state, token


def read_private_token(token_file):
    """Read a checked token without following a final symlink or chmodding it.

    Rechecks ownership and mode on the opened inode to narrow replacement races.
    """
    _posix()
    if not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("secure owner token reads require O_NOFOLLOW support")
    path = _absolute(token_file)
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid()
                or stat.S_IMODE(opened.st_mode) & 0o077):
            raise ValueError("owner token must be an owned regular file with no group or other permissions")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = -1
            return stream.read().strip()
    finally:
        if fd >= 0:
            os.close(fd)
