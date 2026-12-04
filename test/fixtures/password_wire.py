"""Exercise framed password delivery through a real PTY without system credentials.

Only the positive cases substitute the authenticator identity predicate with
one tied to our disposable reader. All terminal flags, output bytes, filtering
and delivery run through the production guard.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import select
import shlex
import subprocess
import sys
import tempfile
import time

LIB = Path(__file__).resolve().parents[2] / 'lib'
TOKEN = 'qa-password-uncopied'
digest = hashlib.sha256(TOKEN.encode()).hexdigest()
source = '''
import hashlib, os, sys, termios, time
tty = termios.tcgetattr(0)
tty[3] &= ~termios.ECHO
termios.tcsetattr(0, termios.TCSANOW, tty)
prompt = sys.argv[1].encode()
for octet in prompt:
    os.write(1, bytes((octet,)))
    time.sleep(.008)
response = sys.stdin.buffer.readline().rstrip(b'\\n')
os.write(1, ('\\r\\nreceived:' + hashlib.sha256(response).hexdigest() + '\\r\\n').encode())
'''
worker_program = '''
import pathlib, sys
sys.path.insert(0, sys.argv[1])
import elevation_guard as g
if sys.argv[3] == 'allow-fixture':
    def disposable_reader(group):
        try:
            return sys.argv[2].encode() in pathlib.Path('/proc/%d/cmdline' % group).read_bytes().split(b'\\0')
        except OSError:
            return False
    g.authentication_process = disposable_reader
g.main('exec /bin/bash --noprofile --norc -i', 100, 30, interactive=True, hello='fixture')
'''


def b64(value):
    return base64.b64encode(value.encode()).decode()


def exercise(directory, mode):
    reader = directory / 'disposable_reader.py'
    reader.write_text(source)
    proc = subprocess.Popen([sys.executable, '-IBu', '-c', worker_program, str(LIB), str(reader),
                             'real-identity' if mode == 'untrusted' else 'allow-fixture'],
                            cwd=directory, env={**os.environ, 'PS1':'ready> ', 'TERM':'xterm', 'HISTFILE':'/dev/null'},
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    pending = bytearray()
    display = bytearray()
    serial = 0
    def send(op, arg):
        nonlocal serial
        if op in ('paste', 'password'):
            serial += 1
            arg = [serial, arg]
        proc.stdin.write((json.dumps([op, arg])+'\n').encode())

    def expect(predicate, timeout=3):
        end = time.monotonic()+timeout
        while time.monotonic() < end:
            while b'\n' in pending:
                line, _, remainder = pending.partition(b'\n')
                pending[:] = remainder
                if not line:
                    continue
                op, value = json.loads(line)
                if op == 'out':
                    display.extend(base64.b64decode(value))
                    assert TOKEN.encode() not in display
                if predicate(op, value):
                    return True
            if select.select([proc.stdout], [], [], max(0, end-time.monotonic()))[0]:
                data = os.read(proc.stdout.fileno(), 65536)
                if not data:
                    raise AssertionError('guard unexpectedly ended')
                pending.extend(data)
        return False
    def ack(result):
        assert expect(lambda op, v: op == 'receipt' and v == [serial,result]), mode
    def start(command, word):
        send('begin', [b64(command+'\r'), word, 'target', 'root'])

    try:
        assert expect(lambda op, v: op == 'available')
        proc.stdin.write(b'start\n')
        assert expect(lambda op, v: op == 'ready')
        assert expect(lambda op, v: b'ready> ' in display)
        word = '认证密码'
        wait_text = word if mode != 'stale' else '不同提示'
        # Supply prompt through the environment, outside the echo of our command.
        (directory/'prompt.txt').write_text(wait_text)
        line = shlex.join([sys.executable, str(reader)]) + ' "$(cat prompt.txt)"'
        if mode == 'stale':
            send('input', b64("printf '\\n认证密码\\n'\r"))
            assert expect(lambda op,v: word.encode() in display)
            line += ' # '+word
        if mode == 'paste':
            send('input', b64(line+'\r'))
        else:
            start(line, word)
        assert expect(lambda op, v: wait_text.encode() in display)
        if mode == 'auto':
            assert expect(lambda op,v: op == 'canSend' and v)
            send('password', b64(TOKEN)); ack(True)
            assert expect(lambda op,v: digest.encode() in display)
            send('password', b64(TOKEN)); ack(False)
        elif mode == 'paste':
            send('paste', b64(TOKEN)); ack(True)
            send('paste', b64(TOKEN)); ack(False)
            assert not expect(lambda op, v: digest.encode() in display, .15)
            send('input', b64('\r'))
            assert expect(lambda op, v: digest.encode() in display)
        else:
            assert not expect(lambda op,v: op == 'canSend' and v, .2)
            send('password', b64(TOKEN)); ack(False)
            if mode == 'untrusted':
                send('paste', b64(TOKEN)); ack(False)
    finally:
        proc.stdin.close()
        try:
            proc.wait(2)
        finally:
            if proc.poll() is None:
                proc.kill();proc.wait(2)
            proc.stdout.close()

with tempfile.TemporaryDirectory() as tmp:
    for case in ('auto', 'paste', 'stale', 'untrusted'):
        exercise(Path(tmp), case)


# A reply delayed beyond the native worker deadline must not complete a later
# paste, even when both operations use the same SSH channel.
sys.path.insert(0, str(LIB))
from native_terminal_guard import Guard
guard = Guard(None, None, None)
guard.ready = guard.started = True
guard.receipt_serial = 42
guard.feed(b'["receipt",[41,true]]\n')
assert guard.receipt is None
guard.feed(b'["receipt",[42,false]]\n')
assert guard.receipt is False
