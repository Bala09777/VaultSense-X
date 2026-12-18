"""Local, passive Linux file evidence for VaultSense's two monitored directories.

No permission events, syscall interception, persistent rules or command lines.
Directory marks are attached to the same objects that the inventory scanned.
"""

import ctypes as ct
import os
import pwd
import select
import stat
import struct
import threading
import time
from collections import deque
from contextlib import suppress
from itertools import islice
from pathlib import Path

from . import scanner, store, vault

# linux/fanotify.h and linux/inotify.h, native endianness, fixed-size UAPI types
FAN_CLOEXEC, FAN_NONBLOCK, FAN_REPORT_PIDFD = 1, 2, 0x80
FAN_MODIFY, FAN_CLOSE_WRITE, FAN_EVENT_ON_CHILD = 2, 8, 0x08000000
FAN_MARK_ADD, FAN_MARK_ONLYDIR = 1, 8
IN_MODIFY, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE = 2, 8, 256, 512
IN_MOVED_FROM, IN_MOVED_TO = 64, 128
IN_DELETE_SELF, IN_MOVE_SELF, IN_IGNORED = 1024, 2048, 32768
IN_ONLYDIR, IN_ISDIR = 0x01000000, 0x40000000
OVERFLOW = 0x4000
META = struct.Struct("=IBBHQii")
INFO = struct.Struct("=BBH")
MOVE = struct.Struct("=iIII")
MAX_DIRS = 128
MAX_PENDING = 512
TTL = 10.0


def _local_name(uid):
    try:
        name = pwd.getpwuid(uid).pw_name
        if name.isprintable() and 0 < len(name) <= 64:
            return name
    except (KeyError, OverflowError, OSError):
        pass
    return f"uid {uid}"


def _snapshot_proc(folder):
    # Keep the executable basename only. The owning UID of the file is irrelevant.
    exe = os.path.basename(os.readlink(folder / "exe"))
    if not exe or not exe.isprintable() or len(exe) > 160:
        raise ValueError("Unavailable executable")
    with (folder / "status").open("rb") as stream:
        for line in stream.read(2048).splitlines():
            if line.startswith(b"Uid:"):
                return int(line.split()[2]), exe
    raise ValueError("No effective uid")


def _alive(pfd):
    if pfd < 0:
        return False
    p = select.poll()
    p.register(pfd, select.POLLIN)
    return not p.poll(0)


def identity(pid, pfd):
    """Drop identity on process exit, unreadable data or a changing executable."""
    if pid <= 0 or pid == os.getpid() or not _alive(pfd):
        return None
    path = Path("/proc") / str(pid)
    try:
        uid, exe = _snapshot_proc(path)
        if (uid, exe) != _snapshot_proc(path) or not _alive(pfd):
            return None
        return dict(pid=pid, uid=uid, account=_local_name(uid), app=exe)
    except (OSError, ValueError, IndexError):
        return None


def _file(st):
    return (
        stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= scanner.MAX_FILE
    )


def _writable(pid, fd, stamp):
    # A writable handle is a lead only. Require the same inode and full scan stamp.
    path = f"/proc/{pid}/fd/{fd}"
    s = os.stat(path)
    if not _file(s) or scanner.stamp(s) != stamp:
        return False
    with open(f"/proc/{pid}/fdinfo/{fd}", "rb") as info:
        for row in info.read(512).splitlines():
            if row.startswith(b"flags:"):
                return (int(row.split()[1], 8) & os.O_ACCMODE) in (
                    os.O_WRONLY,
                    os.O_RDWR,
                )
    return False


def open_candidates(wanted):
    """Bounded fallback for a *current* file change when fanotify is unavailable.

    Compare only object IDs in the local service UID's visible descriptor table.
    No unrelated descriptor names, processes or paths are saved.
    """
    if not wanted or not hasattr(os, "pidfd_open"):
        return
    end = time.monotonic() + 0.14
    with os.scandir("/proc") as items:
        pids = deque(
            (int(x.name) for x in islice(items, 4096) if x.name.isdecimal()), maxlen=384
        )
    remaining = 6000
    for pid in reversed(pids):
        if time.monotonic() > end or remaining <= 0:
            return
        if pid == os.getpid():
            continue
        try:
            if os.stat(f"/proc/{pid}").st_uid != os.geteuid():
                continue
            with os.scandir(f"/proc/{pid}/fd") as handles:
                for h in islice(handles, 192):
                    remaining -= 1
                    if remaining < 0 or time.monotonic() > end:
                        return
                    try:
                        st = h.stat()
                        entry = wanted.get((st.st_dev, st.st_ino))
                        if not entry or not _file(st):
                            continue
                        name, stamp = entry
                        if scanner.stamp(st) != stamp:
                            continue
                        pfd = os.pidfd_open(pid)
                        try:
                            if not _writable(pid, h.name, stamp):
                                continue
                            who = identity(pid, pfd)
                            if (
                                who
                                and who["uid"] == os.geteuid()
                                and _writable(pid, h.name, stamp)
                                and _alive(pfd)
                            ):
                                yield name, stamp, who
                        finally:
                            os.close(pfd)
                    except (ValueError, OSError, IndexError):
                        continue
        except OSError:
            continue


def _fan_init(lib):
    init = lib.fanotify_init
    init.argtypes = (ct.c_uint, ct.c_uint)
    return init(
        FAN_REPORT_PIDFD | FAN_CLOEXEC | FAN_NONBLOCK,
        os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC,
    )


def _fan_add(lib, group, directory):
    mark = lib.fanotify_mark
    mark.argtypes = (ct.c_int, ct.c_uint, ct.c_uint64, ct.c_int, ct.c_char_p)
    return mark(
        group,
        FAN_MARK_ADD | FAN_MARK_ONLYDIR,
        FAN_EVENT_ON_CHILD | FAN_MODIFY | FAN_CLOSE_WRITE,
        directory,
        None,
    )


def _drop(fd):
    if fd >= 0:
        with suppress(OSError):
            os.close(fd)


class Sensor:
    def __init__(self, root, dirty):
        self.root, self.dirty = root, dirty
        self.enabled = True
        self.mode = "APP"
        self.moves = False
        self.covered = self.total = self.dropped = 0
        self.warn = ""
        self.pending = deque(maxlen=MAX_PENDING)
        self.lock = threading.Lock()
        self.paths = None
        self.thread = None
        self.last_probe = -60.0
        self.retry = 0.0

    def status(self):
        return dict(
            mode=self.mode,
            moves=self.moves,
            covered=self.covered,
            total=self.total,
            dropped=self.dropped,
            warning=self.warn,
            enabled=self.enabled,
        )

    def note(self, kind, path, stamp, **fields):
        with self.lock:
            if len(self.pending) == MAX_PENDING:
                self.dropped += 1
            self.pending.append(
                (
                    time.monotonic(),
                    path,
                    stamp,
                    dict(method=kind, at=store.now(), **fields),
                )
            )

    def recent(self):
        with self.lock:
            now = time.monotonic()
            while self.pending and self.pending[0][0] < now - TTL:
                self.pending.popleft()
            return tuple(self.pending)

    def stop(self):
        if self.thread:
            self.halt.set()
            self.thread.join(timeout=0.6)
            if not self.thread.is_alive():
                self.thread = None
        self.paths = None
        self.mode = "APP"
        self.moves = False
        self.covered = 0

    def configure(self, paths):
        # Re-arm after any directory replacement. Never mark a parent, disk or mount.
        if not self.enabled or (
            paths == self.paths and self.thread and self.thread.is_alive()
        ):
            return
        if time.monotonic() < self.retry:
            return
        self.stop()
        if self.thread:
            self.warn = "Local sensor is restarting."
            return
        self.paths = paths
        self.total = len(paths)
        self.warn = ""
        fan = ino = -1
        try:
            lib = ct.CDLL(None, use_errno=True)
            with suppress(AttributeError, OSError):
                fan = _fan_init(lib)
            with suppress(AttributeError, OSError):
                ino = lib.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            mask = (
                IN_ONLYDIR
                | IN_MODIFY
                | IN_CLOSE_WRITE
                | IN_CREATE
                | IN_DELETE
                | IN_MOVED_FROM
                | IN_MOVED_TO
                | IN_DELETE_SELF
                | IN_MOVE_SELF
            )
            wds, dirs, native = {}, {}, set()
            for prefix, key in sorted(
                paths.items(), key=lambda kv: (kv[0].count("/"), kv[0])
            )[:MAX_DIRS]:
                try:
                    with vault.folder(self.root, prefix) as d:
                        st = os.fstat(d)
                        if key != (st.st_dev, st.st_ino):
                            continue
                        if fan >= 0 and _fan_add(lib, fan, d) == 0:
                            native.add(prefix)
                        if ino >= 0:
                            wd = lib.inotify_add_watch(
                                ino, f"/proc/self/fd/{d}".encode("ascii"), mask
                            )
                            if wd >= 0:
                                wds[wd] = prefix
                        dirs[prefix] = key
                except (OSError, ValueError):
                    continue
            if not native:
                _drop(fan)
                fan = -1
            if not wds:
                _drop(ino)
                ino = -1
            if fan < 0 and ino < 0:
                raise OSError("No usable marks")
            self.covered = len(native | set(wds.values()))
            self.moves = bool(wds)
            self.mode = (
                "KERNEL"
                if native
                else "HANDLE"
                if hasattr(os, "pidfd_open")
                else "MOVES"
            )
            if self.covered < self.total or (native and len(native) < self.total):
                self.warn = "Some directories have limited process coverage."
            self.halt = threading.Event()
            self.thread = threading.Thread(
                target=self._loop,
                args=(fan, ino, dirs, wds, native, self.halt),
                daemon=True,
                name="vsx-local-evidence",
            )
            self.thread.start()
            fan = ino = -1  # ownership passed to worker
        except (OSError, RuntimeError, AttributeError, ValueError):
            self.thread = None
            self.unavailable()
        finally:
            _drop(fan)
            _drop(ino)

    def unavailable(self):
        self.mode = "APP"
        self.moves = False
        self.covered = 0
        self.warn = "Linux file events unavailable. Console receipts and imported evidence remain available."
        self.retry = time.monotonic() + 30

    def _stamp(self, path, dirs):
        prefix, name = path.rsplit("/", 1)
        if not name or not path.isprintable() or len(path) > 512 or prefix not in dirs:
            return
        with vault.folder(self.root, prefix) as directory:
            parent = os.fstat(directory)
            if (parent.st_dev, parent.st_ino) != dirs[prefix]:
                return
            st = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if _file(st) and st.st_dev == parent.st_dev:
                return scanner.stamp(st)

    def _native(self, buf, dirs):
        base = 0
        while base + META.size <= len(buf):
            length, version, _, head, mask, filefd, pid = META.unpack_from(buf, base)
            if length < META.size or base + length > len(buf):
                _drop(filefd)
                raise ValueError("Unexpected event length")
            end, cursor = base + length, base + head
            base = end
            pfd = -1
            try:
                if head >= META.size:
                    while cursor + INFO.size <= end:
                        typ, _, size = INFO.unpack_from(buf, cursor)
                        if size < INFO.size or cursor + size > end:
                            break
                        if typ == 4 and size >= 8:  # FAN_EVENT_INFO_TYPE_PIDFD
                            pfd = struct.unpack_from("=i", buf, cursor + 4)[0]
                        cursor += size
                if version != 3 or mask & OVERFLOW:
                    self.dropped += 1
                    self.dirty.set()
                    continue
                if (
                    filefd < 0
                    or pid <= 0
                    or pid == os.getpid()
                    or not mask & (FAN_MODIFY | FAN_CLOSE_WRITE)
                ):
                    continue
                self.dirty.set()
                st = os.fstat(filefd)
                if not _file(st):
                    continue
                rel = Path(os.readlink(f"/proc/self/fd/{filefd}")).relative_to(
                    self.root / "sandbox"
                )
                path = str(rel)
                if (
                    len(rel.parts) < 2
                    or rel.parts[0] not in scanner.FOLDERS
                    or ".." in rel.parts
                ):
                    continue
                stamp = self._stamp(path, dirs)
                if stamp is None or stamp != scanner.stamp(st):
                    continue
                who = identity(pid, pfd)
                if who:
                    self.note(
                        "WRITE" if mask & FAN_MODIFY else "CLOSE", path, stamp, **who
                    )
            except (OSError, ValueError, IndexError):
                continue
            finally:
                _drop(filefd)
                _drop(pfd)

    def _local(self, buf, dirs, wds, native, cookies, wanted):
        off = 0
        while off + MOVE.size <= len(buf):
            wd, mask, cookie, size = MOVE.unpack_from(buf, off)
            off += MOVE.size
            name = os.fsdecode(buf[off : off + size].split(b"\0", 1)[0])
            off += size
            prefix = wds.get(wd)
            if mask & OVERFLOW:
                cookies.clear()
                self.dropped += 1
                self.dirty.set()
                continue
            if prefix is None:
                continue
            self.dirty.set()
            if mask & (IN_IGNORED | IN_MOVE_SELF | IN_DELETE_SELF):
                self.paths = None
                wds.pop(wd, None)
                cookies.clear()
                continue
            if mask & IN_ISDIR or not name.isprintable() or not name or "/" in name:
                continue
            path = prefix + "/" + name
            if len(path) > 512:
                continue
            if cookie and mask & IN_MOVED_FROM:
                if len(cookies) >= MAX_PENDING:
                    cookies.clear()
                    self.dropped += 1
                cookies[cookie] = (time.monotonic(), path)
                continue
            try:
                if cookie and mask & IN_MOVED_TO:
                    then, src = cookies.pop(cookie, (-60, None))
                    if src and src != path and time.monotonic() - then <= 2.0:
                        stamp = self._stamp(path, dirs)
                        if stamp:
                            self.note("MOVE", path, stamp, source=src, destination=path)
                elif (
                    prefix not in native
                    and mask & (IN_CREATE | IN_MODIFY)
                    and len(wanted) < 24
                ):
                    stamp = self._stamp(path, dirs)
                    if stamp:
                        wanted[stamp[:2]] = (path, stamp)
            except (OSError, ValueError):
                continue

    def _loop(self, fan, ino, dirs, wds, native, halt):
        try:
            poll = select.poll()
            for fd in (fan, ino):
                if fd >= 0:
                    poll.register(fd, select.POLLIN)
            cookies, wanted = {}, {}
            while not halt.is_set():
                for fd, flags in poll.poll(60 if wanted else 150):
                    if flags & (select.POLLERR | select.POLLNVAL | select.POLLHUP):
                        raise OSError("Local event stream closed")
                    try:
                        buf = os.read(fd, 8192)
                    except BlockingIOError:
                        continue
                    if not buf:
                        raise OSError("Local event stream closed")
                    if fd == fan:
                        self._native(buf, dirs)
                    else:
                        self._local(buf, dirs, wds, native, cookies, wanted)
                now = time.monotonic()
                if cookies:
                    cookies = {k: v for k, v in cookies.items() if now - v[0] <= 2.0}
                if wanted and now - self.last_probe >= 0.35:
                    self.last_probe = now
                    for name, stamp, who in open_candidates(wanted):
                        self.note("HANDLE", name, stamp, **who)
                    wanted.clear()
        except (OSError, ValueError, RuntimeError, AttributeError):
            self.unavailable()
        finally:
            _drop(fan)
            _drop(ino)
