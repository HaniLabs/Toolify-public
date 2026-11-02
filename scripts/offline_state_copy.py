#!/usr/bin/env python3
"""Copy a stopped Toolify state to a new private directory; never start a service.

Only regular files and directories are supported. This coordinates with the
local service lock; it is not an external-profile or filesystem snapshot.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_release import publish_directory


DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
# A non-cooperating process can swap a regular file for a FIFO between lstat
# and open. Nonblocking open lets fstat refuse it instead of hanging.
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


def identity(info):
    return info.st_dev, info.st_ino


def mode(info):
    value = stat.S_IMODE(info.st_mode)
    if value & ~0o777:
        raise RuntimeError("State contains unsupported special permission bits")
    return value


def inventory(directory_fd, destination=None, prefix=()):
    """Hash regular files via no-follow descriptors, optionally copying them."""
    result = {}
    for name in sorted(os.listdir(directory_fd)):
        before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        relative = prefix + (name,)
        if stat.S_ISDIR(before.st_mode):
            child = os.open(name, DIRECTORY_FLAGS, dir_fd=directory_fd)
            try:
                opened = os.fstat(child)
                if identity(before) != identity(opened):
                    raise RuntimeError("State directory changed during copy")
                directory_mode = mode(opened)
                if destination is not None:
                    target = destination / name
                    target.mkdir(mode=0o700)
                else:
                    target = None
                result[relative] = ("directory", directory_mode)
                result.update(inventory(child, target, relative))
                if destination is not None:
                    target.chmod(directory_mode)
                after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                if identity(after) != identity(opened) or mode(after) != directory_mode:
                    raise RuntimeError("State directory changed during copy")
            finally:
                os.close(child)
        elif stat.S_ISREG(before.st_mode):
            fd = os.open(name, FILE_FLAGS, dir_fd=directory_fd)
            try:
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode) or identity(before) != identity(opened):
                    raise RuntimeError("State file changed during copy")
                if opened.st_nlink != 1:
                    raise RuntimeError("State contains a hard-linked file")
                file_mode = mode(opened)
                digest = hashlib.sha256()
                output_fd = None
                try:
                    if destination is not None:
                        output_fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    while True:
                        block = os.read(fd, 1024 * 1024)
                        if not block:
                            break
                        digest.update(block)
                        if output_fd is not None:
                            view = memoryview(block)
                            while view:
                                count = os.write(output_fd, view)
                                if count <= 0:
                                    raise OSError("Failed to write state copy")
                                view = view[count:]
                    if output_fd is not None:
                        os.fchmod(output_fd, file_mode)
                        os.fsync(output_fd)
                finally:
                    if output_fd is not None:
                        os.close(output_fd)
                after = os.fstat(fd)
                path_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                if (identity(after) != identity(opened) or identity(path_after) != identity(opened)
                        or mode(after) != file_mode or after.st_size != opened.st_size
                        or after.st_mtime_ns != opened.st_mtime_ns or after.st_ctime_ns != opened.st_ctime_ns):
                    raise RuntimeError("State file changed during copy")
                result[relative] = ("file", file_mode, digest.hexdigest())
            finally:
                os.close(fd)
        else:
            raise RuntimeError("State contains a symlink or unsupported filesystem object")
    return result


def copy_offline(source, output):
    if sys.platform not in ("darwin", "linux"):
        raise RuntimeError("Offline state copying requires macOS or Linux")
    source, output = Path(source).absolute(), Path(output).absolute()
    if source.is_symlink() or not source.is_dir():
        raise RuntimeError("Source must be an existing non-symlink directory")
    if output.exists() or output.is_symlink():
        raise RuntimeError("Output must not already exist")
    if output.parent.is_symlink() or not output.parent.is_dir():
        raise RuntimeError("Output parent must be an existing non-symlink directory")
    resolved_source = source.resolve(strict=True)
    resolved_output = output.resolve(strict=False)
    if resolved_output == resolved_source or resolved_source in resolved_output.parents:
        raise RuntimeError("Output must be outside the source state directory")
    root_fd = os.open(source, DIRECTORY_FLAGS)
    lock_fd = None
    try:
        root = os.fstat(root_fd)
        root_mode = mode(root)
        if root_mode & 0o077:
            raise RuntimeError("Source root must be private (no group or other permissions)")
        lock_fd = os.open("service.lock", FILE_FLAGS, dir_fd=root_fd)
        lock = os.fstat(lock_fd)
        if not stat.S_ISREG(lock.st_mode):
            raise RuntimeError("Existing regular service.lock is required")
        if lock.st_nlink != 1:
            raise RuntimeError("State lock must not be hard-linked")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("State directory is owned; stop the service before copying") from None
        if identity(os.stat("service.lock", dir_fd=root_fd, follow_symlinks=False)) != identity(lock):
            raise RuntimeError("State lock changed during copy")
        with tempfile.TemporaryDirectory(prefix=".offline-state-copy-", dir=output.parent) as temporary:
            stage = Path(temporary) / "state"
            stage.mkdir(mode=0o700)
            original = inventory(root_fd, stage)
            stage.chmod(root_mode)
            stage_fd = os.open(stage, DIRECTORY_FLAGS)
            try:
                if inventory(stage_fd) != original or mode(os.fstat(stage_fd)) != root_mode:
                    raise RuntimeError("Copied state did not match source")
            finally:
                os.close(stage_fd)
            if inventory(root_fd) != original:
                raise RuntimeError("Source state changed during copy")
            if identity(os.stat("service.lock", dir_fd=root_fd, follow_symlinks=False)) != identity(lock):
                raise RuntimeError("State lock changed during copy")
            root_now = os.fstat(root_fd)
            path_now = os.stat(source, follow_symlinks=False)
            if (identity(root_now) != identity(root) or identity(path_now) != identity(root)
                    or mode(root_now) != root_mode or mode(path_now) != root_mode):
                raise RuntimeError("Source state directory changed during copy")
            publish_directory(stage, output)
        return {"status": "copied", "files": sum(1 for value in original.values() if value[0] == "file"),
                "directories": sum(1 for value in original.values() if value[0] == "directory")}
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(root_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Stopped state or offline backup directory")
    parser.add_argument("--output", required=True, type=Path, help="New private directory outside source")
    args = parser.parse_args()
    try:
        print(json.dumps(copy_offline(args.source, args.output)))
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"Offline copy failed: {error}\n")


if __name__ == "__main__":
    main()
