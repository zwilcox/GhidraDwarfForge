"""Start user-mode QEMU on a private UNIX debugger socket.

This is the Python form of qemu-socket.sh. Each child gets a short private path,
so no other process can take its debugger endpoint between selection and use.
GDB accepts the path in `target remote`; LLDB needs a unix-connect:// URL.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def listening(path):
    """Read LISTEN state, which leaves QEMU's single debugger connection unused."""
    # Other sockets' names need not be UTF-8, so compare raw bytes.
    wanted = os.fsencode(path)
    with open('/proc/net/unix', 'rb') as table:
        next(table, None)
        for row in table:
            fields = row.rstrip(b'\n').split(None, 7)
            if len(fields) == 8 and fields[3] == b'00010000' and fields[4] == b'0001' and fields[7] == wanted:
                return True
    return False


class QemuSocket:
    """Run `prefix -g SOCKET suffix`, with QEMU's output in log, until wait() or close()."""

    def __init__(self, prefix, suffix, log, startup_seconds=5):
        # A fixed /tmp parent keeps the path within the 108-byte UNIX socket limit.
        self.directory = Path(tempfile.mkdtemp(prefix='ghidra-forge-qemu.', dir='/tmp'))
        self.path = self.directory / 'gdb.socket'
        self.command = [*map(str, prefix), '-g', str(self.path), *map(str, suffix)]
        self.process = None
        try:
            with open(log, 'w', encoding='utf-8') as output:
                self.process = subprocess.Popen(self.command, stdout=output, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + startup_seconds
            while not listening(self.path):
                if self.process.poll() is not None:
                    raise AssertionError('QEMU exited before its debugger socket was ready: ' + str(log))
                if time.monotonic() > deadline:
                    raise AssertionError('QEMU debugger socket startup timed out: ' + str(log))
                time.sleep(0.05)
        except BaseException:
            self.close()
            raise

    def lldb_url(self):
        return 'unix-connect://' + str(self.path)

    def wait(self, timeout=5):
        return self.process.wait(timeout=timeout)

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        shutil.rmtree(self.directory, ignore_errors=True)
