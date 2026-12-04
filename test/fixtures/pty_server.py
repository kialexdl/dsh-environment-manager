"""Loopback-only SSH protocol fixture using the independent libssh server library.

This server accepts a random one-time password, allocates an OS PTY, forwards
input/output, and reports its real window size. It never starts a login shell.
"""
import ctypes as c
from ctypes.util import find_library
import hmac
import os
import pty
import select
import socket
import struct
import sys
import termios
import fcntl
import time

lib = c.CDLL(find_library("ssh"))
P, I, B = c.c_void_p, c.c_int, c.c_char_p


def bind(name, restype, *args):
    f = getattr(lib, "ssh_" + name)
    f.restype, f.argtypes = restype, args
    return f


new = bind("new", P)
new_bind = bind("bind_new", P)
option = bind("bind_options_set", I, P, I, P)
accept = bind("bind_accept_fd", I, P, P, I)
exchange = bind("handle_key_exchange", I, P)
get = bind("message_get", P, P)
kind = bind("message_type", I, P)
sub = bind("message_subtype", I, P)
reject = bind("message_reply_default", I, P)
service = bind("message_service_reply_success", I, P)
password = bind("message_auth_password", B, P)
username = bind("message_auth_user", B, P)
methods = bind("message_auth_set_methods", I, P, I)
authed = bind("message_auth_reply_success", I, P, I)
channel_open = bind("message_channel_request_open_reply_accept", P, P)
yes = bind("message_channel_request_reply_success", I, P)
width = bind("message_channel_request_pty_width", I, P)
height = bind("message_channel_request_pty_height", I, P)
free_msg = bind("message_free", None, P)
read = bind("channel_read_nonblocking", I, P, P, c.c_uint32, I)
write = bind("channel_write", I, P, P, c.c_uint32)
blocking = bind("set_blocking", None, P, I)
is_open = bind("channel_is_open", I, P)
error = bind("get_error", B, P)


def main():
    token = sys.stdin.buffer.readline().strip()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    config, session = new_bind(), new()
    key = os.fsencode(sys.argv[1])
    assert option(config, 3, key) == 0
    print(listener.getsockname()[1], flush=True)
    client, _ = listener.accept()
    assert accept(config, session, client.fileno()) == 0, error(config)
    assert exchange(session) == 0, error(session)
    master, slave = pty.openpty()
    channel = None
    logged_in = started = False
    buf = c.create_string_buffer(32768)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        msg = get(session)
        if msg:
            category, action = kind(msg), sub(msg)
            if category == 4:
                service(msg)
            elif category == 1 and action == 2 and username(msg) == b"probe" and hmac.compare_digest(password(msg) or b"", token):
                logged_in = True
                authed(msg, 0)
            elif category == 2 and action == 1 and logged_in:
                channel = channel_open(msg)
            elif category == 3 and action in (1, 6) and channel:
                fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",height(msg),width(msg),0,0))
                yes(msg)
            elif category == 3 and action == 3 and channel:
                yes(msg)
                started = True
                blocking(session, 0)
            else:
                if category == 1:
                    methods(msg, 2)
                reject(msg)
            free_msg(msg)
        if not started:
            continue
        if not is_open(channel):
            return
        n = read(channel, buf, len(buf), 0)
        if n > 0:
            os.write(master, buf.raw[:n])
        for fd in select.select([master, slave], [], [], 0.015)[0]:
            data = os.read(fd, 16384)
            if fd == slave:
                cols, rows = os.get_terminal_size(slave)
                os.write(slave, f"real-terminal-{rows}x{cols}\n".encode())
            else:
                write(channel, data, len(data))


if __name__ == "__main__":
    main()
