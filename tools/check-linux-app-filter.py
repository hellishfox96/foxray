#!/usr/bin/env python3
"""Test whether fanotify can classify an ordinary exec before its first TCP socket."""

import argparse
import ctypes
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile


FAN_CLOEXEC = 0x01
FAN_CLASS_CONTENT = 0x04
FAN_MARK_ADD = 0x01
FAN_OPEN_EXEC_PERM = 0x00040000
FAN_ALLOW = 0x01
FANOTIFY_METADATA_VERSION = 3
AT_FDCWD = -100
EVENT = struct.Struct("=IBBHQii")
RESPONSE = struct.Struct("=iI")

PROBE = """
import socket
import sys

with socket.socket() as connection:
    connection.settimeout(1.0)
    try:
        connection.connect(('127.0.0.1', int(sys.argv[1])))
    except (TimeoutError, ConnectionResetError, ConnectionRefusedError, PermissionError):
        sys.exit(10)
"""


def checked(result):
    if result == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def mark_executable(executable):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = (ctypes.c_uint, ctypes.c_uint)
    libc.fanotify_init.restype = ctypes.c_int
    libc.fanotify_mark.argtypes = (
        ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p,
    )
    libc.fanotify_mark.restype = ctypes.c_int
    events = checked(libc.fanotify_init(FAN_CLOEXEC | FAN_CLASS_CONTENT, os.O_RDONLY | os.O_CLOEXEC))
    try:
        checked(libc.fanotify_mark(events, FAN_MARK_ADD, FAN_OPEN_EXEC_PERM, AT_FDCWD, os.fsencode(executable)))
    except BaseException:
        os.close(events)
        raise
    return events


def run_marked(executable, args, group):
    events = mark_executable(executable)
    pid = None
    waited = False
    try:
        pid = os.fork()
        if pid == 0:
            try:
                os.execv(executable, args)
            finally:
                os._exit(127)
        if not select.select([events], [], [], 8)[0]:
            raise RuntimeError("No permission event was received for the test executable")
        event = os.read(events, EVENT.size)
        if len(event) != EVENT.size:
            raise RuntimeError("Unexpected size of fanotify event")
        length, version, _, metadata_length, mask, executable_fd, event_pid = EVENT.unpack(event)
        if executable_fd >= 0:
            try:
                if (length != EVENT.size or metadata_length != EVENT.size
                        or version != FANOTIFY_METADATA_VERSION or not mask & FAN_OPEN_EXEC_PERM
                        or event_pid != pid):
                    raise RuntimeError("Unexpected fanotify permission event")
                (group / "cgroup.procs").write_text(str(pid), encoding="ascii")
                response = RESPONSE.pack(executable_fd, FAN_ALLOW)
                if os.write(events, response) != len(response):
                    raise RuntimeError("Short response to fanotify")
            finally:
                os.close(executable_fd)
        else:
            raise RuntimeError("The kernel did not provide an executable file descriptor")

        status = os.waitpid(pid, 0)[1]
        waited = True
        return os.waitstatus_to_exitcode(status)
    finally:
        if pid and not waited:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        os.close(events)
        if pid and not waited:
            os.waitpid(pid, 0)


def run_command(args, text=None):
    subprocess.run(args, input=text, text=True, check=True, timeout=10)


def expect(actual, expected, step):
    if actual != expected:
        raise RuntimeError(f"{step}: expected exit {expected}, got {actual}")
    print(step, flush=True)


def check_filter():
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise RuntimeError("This check needs Linux and root in a separate network namespace")
    if os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        raise RuntimeError("Refusing to modify the main network namespace. Use sudo unshare --net -- …")
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise RuntimeError("A unified, writable cgroup v2 hierarchy is required")
    for command in ("ip", "nft"):
        if not shutil.which(command):
            raise RuntimeError(f"Missing command: {command}")

    run_command(["ip", "link", "set", "lo", "up"])
    with tempfile.TemporaryDirectory(prefix="foxray-exec-test-") as folder, socket.socket() as server:
        target = Path(folder) / "selected-probe"
        shutil.copyfile(sys.executable, target)
        target.chmod(0o700)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        port = str(server.getsockname()[1])
        args = [str(target), "-I", "-c", PROBE, port]
        expect(subprocess.run(args, timeout=5).returncode, 0, "Baseline: test executable connects")

        group = Path("/sys/fs/cgroup") / f"foxray-exec-test-{os.getpid()}"
        table = f"foxray_exec_test_{os.getpid()}"
        group.mkdir()
        installed = False
        try:
            run_command(["nft", "-f", "-"], f"""
table inet {table} {{
    chain output {{
        type filter hook output priority filter; policy accept;
        socket cgroupv2 level 1 "{group.name}" oifname != "foxray-test-tun" counter drop
    }}
}}
""")
            installed = True
            expect(run_marked(target, args, group), 10, "VPN absent: selected executable is blocked")
            expect(subprocess.run(args, timeout=5).returncode, 0, "Control: same executable without classification connects")

            # Use loopback as the allowed interface for this isolated test only.
            run_command(["nft", "-f", "-"], f"""
flush chain inet {table} output
add rule inet {table} output socket cgroupv2 level 1 "{group.name}" oifname != "lo" counter drop
""")
            expect(run_marked(target, args, group), 0, "Allowed interface: selected executable connects")
        finally:
            try:
                if installed:
                    run_command(["nft", "delete", "table", "inet", table])
            finally:
                group.rmdir()
        expect(subprocess.run(args, timeout=5).returncode, 0, "Cleanup: test executable connects")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    if sys.platform.startswith("linux"):
        signal.signal(signal.SIGTERM, stop_check)
    try:
        check_filter()
    except (AttributeError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Check failed: {error}\n")


def stop_check(_signal, _frame):
    raise RuntimeError("Test timed out or was stopped")


if __name__ == "__main__":
    main()
