#!/usr/bin/env python3
"""Convert a tar stream on stdin into an initramfs cpio (newc) on stdout.

Used by setup-bedrock.sh on `docker export` output. Streams, so it needs
neither root nor scratch space, and keeps owners, modes and hard links. bsdtar's
tar-to-newc conversion turns hard links into empty files, which breaks images
like Ubuntu's, whose /usr/bin/env is a hard link to a coreutils multicall binary.

The kernel's initramfs unpacker links an entry to an earlier one with the same
inode when nlink >= 2. A streamed tar doesn't say which files will be linked
later, so every regular file gets nlink = 2.

With SOURCE_DATE_EPOCH set, mtimes are clamped to it, so that every export of
one image gives a byte-identical archive.
"""

import os
import stat
import sys
import tarfile

CHUNK = 1 << 20
CLAMP_MTIME = os.environ.get("SOURCE_DATE_EPOCH")
CLAMP_MTIME = int(CLAMP_MTIME) if CLAMP_MTIME else None


def mtime(member):
    if member is None:
        return 0
    seconds = int(member.mtime)
    return seconds if CLAMP_MTIME is None else min(seconds, CLAMP_MTIME)


def pad(out, length):
    out.write(b"\0" * (-length % 4))


def write_header(out, name, ino, mode, member, nlink, size, rdev=(0, 0)):
    name_bytes = name.encode() + b"\0"
    fields = (
        ino,
        mode,
        member.uid if member else 0,
        member.gid if member else 0,
        nlink,
        mtime(member) & 0xFFFFFFFF,
        size,
        0,
        0,
        rdev[0],
        rdev[1],
        len(name_bytes),
        0,
    )
    out.write(b"070701" + b"".join(b"%08X" % field for field in fields))
    out.write(name_bytes)
    pad(out, 110 + len(name_bytes))


def archive_path(name):
    return name.removeprefix("./").rstrip("/")


def main():
    out = sys.stdout.buffer
    inodes = {}
    next_ino = 1
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
        for member in tar:
            name = archive_path(member.name)
            if name in ("", "."):
                continue
            perm = member.mode & 0o7777

            if member.islnk():
                target = archive_path(member.linkname)
                if target not in inodes:
                    sys.exit(f"hard link {name} precedes its target {target}")
                write_header(out, name, inodes[target], stat.S_IFREG | perm, member, 2, 0)
                continue

            ino = next_ino
            next_ino += 1
            if member.isreg():
                inodes[name] = ino
                write_header(out, name, ino, stat.S_IFREG | perm, member, 2, member.size)
                data = tar.extractfile(member)
                while chunk := data.read(CHUNK):
                    out.write(chunk)
                pad(out, member.size)
            elif member.issym():
                target = member.linkname.encode()
                write_header(out, name, ino, stat.S_IFLNK | 0o777, member, 1, len(target))
                out.write(target)
                pad(out, len(target))
            elif member.isdir():
                write_header(out, name, ino, stat.S_IFDIR | perm, member, 2, 0)
            elif member.ischr() or member.isblk():
                kind = stat.S_IFCHR if member.ischr() else stat.S_IFBLK
                rdev = (member.devmajor, member.devminor)
                write_header(out, name, ino, kind | perm, member, 1, 0, rdev)
            elif member.isfifo():
                write_header(out, name, ino, stat.S_IFIFO | perm, member, 1, 0)
            else:
                sys.exit(f"unsupported tar entry type {member.type!r}: {member.name}")

    write_header(out, "TRAILER!!!", 0, 0, None, 1, 0)
    out.flush()


if __name__ == "__main__":
    main()
