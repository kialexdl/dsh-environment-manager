"""Run the package-pinned guard inside an authorized user switch."""
import base64
import hashlib
import os
import select
import stat
import struct
import sys
import time
import zlib


def read_exact(fd, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError()
        part = os.read(fd, size-len(data))
        if not part:
            raise ValueError()
        data.extend(part)
    return bytes(data)


address, parent, digest, encoded = sys.argv[1:]
command = zlib.decompress(base64.b64decode(encoded, validate=True)).decode('utf8')
try:
    # The parent grants only traversal, not directory listing, across users.
    directory = os.open('/tmp/.dsh-pty-'+address, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    if os.fstat(directory).st_uid != os.stat('/proc/'+parent).st_uid:
        raise ValueError()
    down = os.open('down', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    up = os.open('up', os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    os.close(directory)
    for fd in (down, up):
        info = os.fstat(fd)
        if not stat.S_ISFIFO(info.st_mode) or info.st_mode & 0o077:
            raise ValueError()
        os.set_blocking(fd, True)
    os.write(up, str(os.getpid()).encode('ascii'))
    deadline = time.monotonic()+5
    size, cols, rows = struct.unpack('!III', read_exact(down, 12, deadline))
    if not 0 < size <= 131072:
        raise ValueError()
    source = read_exact(down, size, deadline)
    if hashlib.sha256(source).hexdigest() != digest:
        raise ValueError()
except (OSError, ValueError, struct.error):
    sys.exit('无法校验切换后的终端辅助通道，未启动新命令行')
scope = {'__name__': 'dsh_switched_guard', 'guard_source': source}
exec(compile(source, '<dsh-switched-guard>', 'exec'), scope)
os.dup2(down, 0)
os.dup2(up, 1)
os.close(down)
os.close(up)
scope['main'](command, cols, rows, interactive=True, nested=True)
