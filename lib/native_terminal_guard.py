"""Host-side guarded PTY protocol for the native libssh2 worker."""
import base64
import hashlib
import json
import os
import secrets
import select
import shlex
import time
import unicodedata

LIB = os.path.dirname(__file__)


def program(startup, cols, rows):
    hello = secrets.token_hex(16)
    with open(os.path.join(LIB, 'elevation_guard.py'), encoding='utf8') as source:
        payload = json.dumps([source.read(), startup or '', cols, rows, hello]).encode()
    with open(os.path.join(LIB, 'pty_bootstrap.py'), encoding='utf8') as source:
        command = shlex.join(['/usr/bin/python3', '-I', '-S', '-u', '-c', source.read(),
                              str(len(payload)), hashlib.sha256(payload).hexdigest()])
    return ('exec '+command).encode(), payload, hello


class Guard:
    def __init__(self, remote, api, emit):
        self.remote = remote
        self.api = api
        self.emit = emit
        self.raw = bytearray()
        self.started = self.ready = self.can_send = False
        self.receipt = None
        self.receipt_serial = 0
        self.identity_serial = 0
        self.identity_reply = None
        self.run_reply = None
        self.run_serial = 0
        self.preamble_bytes = 0

    def open(self, settings):
        command, payload, hello = program(settings.get('startup'), settings['cols'], settings['rows'])
        self.greeting = json.dumps(['available', hello], separators=(',', ':')).encode()
        self.channel = self.remote.channel()
        try:
            if self.api.channel_process_startup(self.channel, b'exec', 4, command, len(command)) < 0:
                raise OSError('远端没有启动交互辅助程序')
            self.write(payload)
            self.wait(lambda: self.ready)
            return self.channel
        except (ValueError, OSError):
            self.api.channel_free(self.channel)
            if self.started:
                raise
            return None

    def write(self, data):
        self.remote.terminal_command(self.channel, 'input', {'data': base64.b64encode(data).decode()})

    def send(self, op, data):
        self.write((json.dumps([op, data])+'\n').encode())

    def feed(self, block):
        self.raw.extend(block)
        while b'\n' in self.raw:
            line, _, self.raw = self.raw.partition(b'\n')
            if len(line) > 65536:
                raise ValueError('终端数据格式无效')
            if not self.started:
                self.preamble_bytes += len(line)+1
                if self.preamble_bytes > 65536:
                    raise ValueError('远端登录提示过长，未启动终端控制协议')
                if line == self.greeting:
                    self.started = True
                    self.write(b'start\n')
                continue
            op, value = json.loads(line)
            if op == 'ready' and value is True:
                self.ready = True
            elif self.ready and op == 'out':
                self.emit(event='output', data=value)
            elif self.ready and op == 'inputEcho':
                self.emit(event='inputEcho', data=value)
            elif self.ready and op == 'runInput':
                if value[0] == self.run_serial:
                    self.run_reply = value
            elif self.ready and op == 'canSend':
                self.can_send = value is True
            elif self.ready and op == 'identity' and value[0] == self.identity_serial:
                self.identity_reply = value
            elif self.ready and op == 'receipt':
                serial, accepted = value
                if serial == self.receipt_serial:
                    self.receipt = accepted is True
            else:
                raise ValueError('终端控制数据无效')
        if len(self.raw) > 65536:
            raise ValueError('终端数据格式无效')

    def wait(self, done):
        deadline = time.monotonic()+5
        while time.monotonic() < deadline:
            self.api.session_set_blocking(self.remote.session, 0)
            try:
                block = self.remote.drain_once(self.channel, 0)
                self.remote.drain_once(self.channel, 1)
                eof = self.api.channel_eof(self.channel)
            finally:
                self.api.session_set_blocking(self.remote.session, 1)
            if block:
                self.feed(block)
                if done():
                    return
            elif eof:
                break
            else:
                select.select([self.remote.sock], [], [], .03)
        raise OSError('远端终端未确认操作')

    def command(self, req):
        op = req['op']
        if op == 'run.input':
            self.run_serial += 1
            self.run_reply = None
            self.send('runInput', [self.run_serial, req['action'], req['runId'], req.get('data')])
            self.wait(lambda: self.run_reply is not None)
            return self.run_reply[1]
        if op in ('switch.identity', 'switch.foreground'):
            self.identity_serial += 1
            self.identity_reply = None
            self.send('identity', [self.identity_serial, None if op == 'switch.foreground' else req['shellPid']])
            self.wait(lambda: self.identity_reply is not None)
            return self.identity_reply[1]
        if op == 'switch.state':
            return {'guarded': True, 'canSend': self.can_send}
        if op in ('switch.password', 'terminal.pastePassword'):
            secret = req.get('password')
            if ((op == 'switch.password' and not self.can_send) or not isinstance(secret, str) or not secret or
                    any(unicodedata.category(c) in ('Cc', 'Cs', 'Zl', 'Zp') for c in secret) or len(secret.encode()) > 4095):
                raise ValueError('远端尚未确认安全密码提示')
            self.can_send = False
            self.receipt = None
            self.receipt_serial += 1
            self.send('paste' if op == 'terminal.pastePassword' else 'password', [self.receipt_serial, base64.b64encode(secret.encode()).decode()])
            self.wait(lambda: self.receipt is not None)
            if not self.receipt:
                raise ValueError('远端密码提示已改变，未发送')
            return {'sent': True}
        if op == 'resize':
            self.send('resize', [req['cols'], req['rows']])
        else:
            self.can_send = False
            action = {'input': 'input', 'switch.begin': 'begin', 'switch.end': 'end'}[op]
            data = req.get('data')
            if op == 'switch.begin':
                data = [data, req.get('waitFor') or '', req.get('passwordSource') or '', req.get('expectedUser') or '']
            self.send(action, data)
        return {}
