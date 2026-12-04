"""Validate process-tree and terminal conditions with deterministic Linux proc records."""
import importlib.util
import io
from pathlib import Path
from unittest.mock import patch
spec = importlib.util.spec_from_file_location('guard', Path(__file__).resolve().parents[2]/'lib/elevation_guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
from termios import ECHO, ICANON

def process(leaf, euid, children=None):
    nodes = {'/proc/41/task/41/children': b'42', '/proc/42/task/42/children': children or b'',
             '/proc/42/status': ('Name:\t%s\nUid:\t1000\t%d\t0\t1000\n' % (leaf, euid)).encode()}
    def proc(path, mode):
        return io.BytesIO(nodes[path])
    with patch('builtins.open', proc), patch.object(guard.os, 'getpgid', return_value=41):
        return guard.authentication_process(41)

assert process('su', 0)
assert process('sudo', 0)
assert not process('su', 1000)
assert not process('bash', 0)
assert not process('sudo', 0, b'43 44')
with patch.object(guard, 'authentication_process', return_value=True), patch.object(guard.os, 'tcgetpgrp', return_value=41):
    for flags, expected in [(ICANON, True), (ICANON | ECHO, False), (0, False)]:
        with patch.object(guard.termios, 'tcgetattr', return_value=(0, 0, 0, flags)):
            assert guard.waiting(7, b'Password:', True) == expected
            assert guard.waiting(7, '密码：'.encode(), True) == expected
            assert not guard.waiting(7, b'Password:', False)
            assert not guard.waiting(7, b'Password:\r\n$ ', True)
with patch.object(guard, 'authentication_process', side_effect=PermissionError('hidepid')), \
        patch.object(guard.os, 'tcgetpgrp', return_value=41), patch.object(guard.termios, 'tcgetattr', return_value=(0, 0, 0, ICANON)):
    assert not guard.waiting(7, b'Password:', True)

with patch.object(guard, 'authentication_process', return_value=True), \
        patch.object(guard.os, 'tcgetpgrp', side_effect=[41, 82]), \
        patch.object(guard.termios, 'tcgetattr', return_value=(0, 0, 0, ICANON)):
    assert not guard.password_reader(7)

assert guard.credential_matches(b'[sudo] password for alice: ', 'alice')
assert not guard.credential_matches(b'[sudo] password for root: ', 'alice')
assert not guard.credential_matches(b'Password:', 'alice')

assert not guard.credential_matches(b'[sudo] password ', 'alice', 'assword', 'target', 'root')
assert not guard.credential_matches(b'[sudo] password for alice:', 'alice', 'assword', 'target', 'root')
assert guard.credential_matches(b'[sudo] password for alice:', 'alice', 'assword', 'login', 'root')
assert guard.credential_matches(b'[sudo] password for root:', 'alice', 'assword', 'target', 'root')
assert not guard.credential_matches(b'[sudo] password for alice:', None, 'assword', 'target', 'root', 'alice')
assert guard.credential_matches(b'[sudo] password for alice:', None, 'assword', 'login', 'root', 'alice')
assert guard.credential_matches(b'Password', None, 'assword', 'target', 'root', 'alice')
assert guard.credential_matches('认证口令'.encode(), 'alice', '认证', 'target', 'root')
assert not guard.valid_text('first\rsecond', 128)
assert not guard.valid_text('first\x9bsecond', 128)
assert not guard.valid_text('first\u2028second', 128)
assert not guard.valid_text('too long'*20, 128)
with patch.object(guard, 'password_reader', return_value=True):
    assert not guard.waiting(7, b'prefix marker\r\n', True, 'marker')
    assert not guard.waiting(7, b'sudo -p marker', True, 'marker', 'sudo -p marker su')
    assert guard.waiting(7, b'sudo -p marker su\r\nmarker', True, 'marker', 'sudo -p marker su')
    assert not guard.waiting(7, b'Marker', True, 'marker')

# sudo's use_pty mode may leave its monitor on the outer terminal with the
# interactive shell in a separate session. Exercise real job control without
# changing machine credentials or installing sudo during tests.
import os
import pty
import pwd
import select
import signal
import time

notify_read, notify_write = os.pipe()
outer, outer_tty = pty.fork()
if outer == 0:
    os.close(notify_read)
    inner, inner_tty = pty.fork()
    if inner == 0:
        os.close(notify_write)
        os.environ['PS1'] = 'fixture-ready> '
        os.execl('/bin/bash', 'bash', '--noprofile', '--norc', '-i')
    try:
        prompt = bytearray()
        end = time.monotonic() + 4
        while b'fixture-ready>' not in prompt and time.monotonic()<end:
            if select.select([inner_tty], [], [], .2)[0]:
                prompt.extend(os.read(inner_tty, 4096))
        os.write(notify_write, (str(inner)+'\n').encode())
        os.close(notify_write)
        os.waitpid(inner, 0)
    finally:
        os.close(inner_tty)
        os._exit(0)
os.close(notify_write)
inner = None
try:
    assert select.select([notify_read], [], [], 6)[0]
    inner = int(os.read(notify_read, 100))
    assert guard.foreground_identity(outer_tty, inner) == {
        'effectiveUid': os.geteuid(), 'effectiveUser': pwd.getpwuid(os.geteuid()).pw_name}
    assert guard.foreground_identity(outer_tty, os.getpid()) is None
    assert guard.foreground_shell(outer_tty) == {
        'shellPid':inner, 'effectiveUid':os.geteuid(), 'effectiveUser':pwd.getpwuid(os.geteuid()).pw_name}
finally:
    os.close(notify_read)
    if inner:
        try:
            os.kill(inner, signal.SIGKILL)
        except ProcessLookupError:
            pass
    os.close(outer_tty)
    os.waitpid(outer, 0)
