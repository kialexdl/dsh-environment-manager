"""Guard private password entry on an operator-owned Linux pseudo-terminal."""
import base64
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time
import unicodedata

prompt = re.compile(r"(?:password(?:\s+for\s+[^:\r\n]+)?|passwort|mot de passe|contraseña|密[码碼]|口令)\s*[:：]\s*$", re.I)
ansi = re.compile(rb'\x1b\[[0-?]*[ -/]*[@-~]')

def emit(op, value):
    sys.stdout.write(json.dumps([op, value], separators=(',', ':'))+'\n')
    sys.stdout.flush()

def resize(fd, x, y):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', int(y), int(x), 0, 0))

def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]

def process_children(pid):
    try:
        with open('/proc/%d/task/%d/children' % (pid, pid), 'rb') as f:
            return [int(s) for s in f.read().split()]
    except FileNotFoundError:
        # Some kernels omit the optional task/children file. Reconstruct parentage only
        # from a fully visible proc mount. Permission errors fail the caller closed.
        with open('/proc/mounts', 'rb') as f:
            full = any(m[1] == b'/proc' and m[2] == b'proc'
                       and not any(opt.startswith(b'hidepid=') and opt != b'hidepid=0' for opt in m[3].split(b','))
                       for m in (line.split() for line in f) if len(m) >= 4)
        if not full:
            raise PermissionError()
        children = []
        for candidate in os.listdir('/proc'):
            if not candidate.isdigit():
                continue
            try:
                with open('/proc/'+candidate+'/stat', 'rb') as f:
                    fields = f.read().rsplit(b') ', 1)[1].split()
            except FileNotFoundError:
                continue
            if int(fields[1]) == pid:
                children.append(int(candidate))
        return children

def authentication_process(group):
    # Fail closed on hidepid/unsupported platforms. A shell in readline may turn echo off.
    # Require a single foreground process tree ending in a privileged su/sudo without a child shell.
    pid = group
    for _ in range(12):
        children = process_children(pid)
        if not children:
            break
        if len(children) != 1 or os.getpgid(children[0]) != group:
            return False
        pid = children[0]
    else:
        return False
    with open('/proc/%d/status' % pid, 'rb') as f:
        fields = dict(x.split(b':', 1) for x in f.read().splitlines() if b':' in x)
    return fields[b'Name'].strip() in (b'su', b'sudo') and int(fields[b'Uid'].split()[1]) == 0

def password_reader(fd):
    """The recipient must be a waiting foreground authenticator with echo disabled."""
    try:
        flags = termios.tcgetattr(fd)[3]
        group = os.tcgetpgrp(fd)
        if group <= 0 or flags & termios.ECHO or not (flags & termios.ICANON) or not authentication_process(group):
            return False
        # Reading a process tree can take time. Recheck its terminal after
        # the proof and immediately before accepting any credential.
        current = termios.tcgetattr(fd)[3]
        return bool(os.tcgetpgrp(fd) == group and not (current & termios.ECHO) and current & termios.ICANON)
    except (OSError, ValueError, IndexError, KeyError, termios.error):
        return False

def current_line(tail):
    # The PTY bytes precede browser rendering. Only the current line can arm
    # a secret, never a prior banner, command echo, or a historic challenge.
    return re.split(r'[\r\n]', ansi.sub(b'', tail).decode('utf8', 'replace'))[-1]

def valid_text(value, limit):
    return (isinstance(value, str) and bool(value) and
            not any(unicodedata.category(c) in ('Cc', 'Cs', 'Zl', 'Zp') for c in value) and
            len(value.encode('utf8')) <= limit)

def waiting(fd, tail, allowed, wait_for='', command_echo=''):
    if not allowed:
        return False
    line = current_line(tail)
    if wait_for:
        if wait_for not in line:
            return False
        # Readline echoes input while handing off its foreground job. A
        # complete or partial echo of the submitted command is not a prompt.
        if line.strip() and (command_echo.startswith(line.strip()) or
                             (command_echo and command_echo in line)):
            return False
    elif not prompt.search(line):
        return False
    return password_reader(fd)

def foreground_identity(terminal, shell_pid):
    """Resolve the named foreground shell through kernel metadata in the SSH login namespace.

    sudo's monitor may allocate a second PTY. Follow the shell's process
    ancestry to the actual outer foreground group, checking the nested
    shell is foreground on its own tty as well. Reading /proc is optional;
    restricted metadata leaves the operator's terminal usable.
    """
    try:
        import pwd
        if type(shell_pid) is not int or not 0 < shell_pid <= 0x7fffffff:
            return None
        foreground = os.tcgetpgrp(terminal)
        if foreground <= 0:
            return None
        def proc_stat(pid):
            with open('/proc/%d/stat' % pid, 'rb') as source:
                return source.read().rsplit(b') ', 1)[1].split()
        fields = proc_stat(shell_pid)
        proc_stat_start = fields[19]
        # stat fields 4/5/7/8: parent, group, controlling tty, foreground group
        if int(fields[4]) == 0 or int(fields[2]) != int(fields[5]) or fields[0] == b'Z':
            return None
        pid = shell_pid
        for _ in range(64):
            if pid == foreground:
                break
            pid = int(fields[1])
            if pid <= 1:
                return None
            fields = proc_stat(pid)
        else:
            return None
        with open('/proc/%d/status' % shell_pid, 'rb') as source:
            meta = dict(pair.split(b':', 1) for pair in source.read().splitlines() if b':' in pair)
        uids = [int(value) for value in meta[b'Uid'].split()]
        # A setuid authentication process with real uid of the caller is never
        # an authenticated shell. UID translation is relative to this login,
        # equally valid on a host or in the SSH server's own container.
        if len(uids) != 4 or len(set(uids)) != 1 or meta[b'Name'].strip() not in (b'bash', b'-bash'):
            return None
        # Refuse a recycled PID or a foreground job starting during the check.
        final = proc_stat(shell_pid)
        if final[19] != proc_stat_start or int(final[2]) != int(final[5]) or os.tcgetpgrp(terminal) != foreground:
            return None
        return {'effectiveUid': uids[1], 'effectiveUser': pwd.getpwuid(uids[1]).pw_name}
    except (OSError, ValueError, IndexError, KeyError, termios.error):
        return None

def foreground_shell(terminal):
    """Identify only a unique foreground Bash. This is not a readiness signal."""
    try:
        group = os.tcgetpgrp(terminal)
        if group <= 0:
            return None
        pending = [group]
        visited = set()
        found = None
        while pending and len(visited) < 64:
            pid = pending.pop()
            if pid in visited:
                return None
            visited.add(pid)
            if foreground_identity(terminal, pid):
                if found is not None:
                    return None
                found = pid
                if pid == group:
                    break
            else:
                pending.extend(process_children(pid))
        if pending or found is None or os.tcgetpgrp(terminal) != group:
            return None
        identity = foreground_identity(terminal, found)
        return dict(identity, shellPid=found) if identity else None
    except (OSError, ValueError, IndexError, KeyError, termios.error):
        return None

def credential_matches(tail, sudo_login, wait_for='', source='', target='', login_user=''):
    line = current_line(tail)
    if wait_for:
        # A configured literal can describe a local PAM challenge in any
        # language. When sudo names the password owner, verify that name
        # before releasing the chosen credential, even across split writes.
        expected = target if source == 'target' else (login_user or sudo_login)
        named = re.search(r'(?i)\bpassword\s+for\s+([^:：]+)[:：]', line)
        if named:
            return named.group(1).strip() == expected
        if sudo_login is None and not re.match(r'^\s*\[sudo\]', line, re.I):
            return re.search(r'(?i)\bpassword\s+for(?:\s|$)', line) is None
        suffix = re.sub(r'^\s*(?:\[sudo\]\s*)?', '', line, flags=re.I).lower()
        return bool(suffix) and not ('password for '.startswith(suffix) or suffix.startswith('password for '))
    if sudo_login is None:
        return True
    return re.search(r'(?i)password for '+re.escape(sudo_login)+r'\s*:\s*$', line) is not None

def trusted_launcher(path):
    # A site launcher receives the fixed root program argv. Its path and every
    # directory must belong to root and cannot be replaceable by another user.
    import stat
    for candidate in {path, os.path.realpath(path)}:
        current = '/'
        for part in candidate.split('/')[1:]:
            if not part or part in ('.', '..'):
                return False
            current = os.path.join(current, part)
            attr = os.lstat(current)
            if attr.st_uid != 0 or stat.S_ISLNK(attr.st_mode) or attr.st_mode & 0o022:
                return False
    return stat.S_ISREG(os.stat(path).st_mode) and os.access(path, os.X_OK)

class SharedPromptTicket:
    """Publish a data-only, owner-private nonce for the target root Bash.

    The name binds to this session's actual Bash pid and kernel start time.
    This also works on Linux hosts that restrict cross-user proc/environ.
    No code is taken from this directory.
    """
    def __init__(self, child, command):
        self.directory = self.fd = None
        marker = re.match(r'^: DSH_MANAGED_PROMPT_V1=([0-9a-f]{40}); ', command)
        self.nonce = marker.group(1).encode('ascii') if marker else None
        self.child = child

    def open(self):
        if self.fd is not None or not self.nonce:
            return
        try:
            with open('/proc/%d/stat' % self.child, 'rb') as stream:
                start = int(stream.read().rsplit(b') ', 1)[1].split()[19])
            self.directory = '/tmp/.dsh-shared-prompt-v1-%d-%d-%d' % (os.geteuid(), self.child, start)
            os.mkdir(self.directory, 0o700)
            self.fd = os.open(self.directory, os.O_DIRECTORY | os.O_NOFOLLOW)
            slot = os.open('session', os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                           0o600, dir_fd=self.fd)
            with os.fdopen(slot, 'wb') as output:
                output.write(self.nonce)
        except OSError:
            # A conflicting/dangling entry never grants permission to attach.
            self.close()

    def close(self):
        if self.fd is None:
            return
        try:
            os.unlink('session', dir_fd=self.fd)
        except OSError:
            pass
        try:
            if os.path.samestat(os.stat(self.directory, follow_symlinks=False), os.fstat(self.fd)):
                os.rmdir(self.directory)
        except OSError:
            pass
        os.close(self.fd)
        self.fd = None

class RunInput:
    """One private input terminal per invocation. Old replies cannot reach Bash."""
    def __init__(self):
        self.master = self.slave = self.run_id = None

    def close(self):
        for fd in (self.master, self.slave):
            if fd is not None:
                os.close(fd)
        self.master = self.slave = self.run_id = None

    def open(self, run_id, cols, rows):
        if not isinstance(run_id, str) or not re.fullmatch(r'[0-9a-f]{32}', run_id):
            return None
        self.close()
        try:
            self.master, self.slave = pty.openpty()
            os.set_blocking(self.master, False)
            self.run_id = run_id
            resize(self.slave, cols, rows)
            return os.ttyname(self.slave)
        except (OSError, termios.error):
            self.close()
            return None

    def accepts_reply(self, run_id):
        return (self.run_id == run_id and self.slave is not None and
                bool(termios.tcgetattr(self.slave)[3] & termios.ECHO))

    def reply(self, run_id, encoded, owner=False):
        if self.run_id != run_id or self.slave is None:
            return False
        if not owner and not self.accepts_reply(run_id):
            return False
        data = base64.b64decode(encoded, validate=True)
        if not owner and len(data) > 1024:
            return False
        sent = 0
        try:
            while sent < len(data):
                count = os.write(self.master, data[sent:])
                if not count:
                    break
                sent += count
        except OSError:
            pass
        if sent != len(data):
            return 'partial' if sent else False
        return True

def main(command, cols, rows, launcher='', interactive=False, hello=None):
    if launcher and not trusted_launcher(launcher):
        return

    if interactive:
        # A host that cannot start the helper is allowed to use a normal SSH shell.
        # No remote shell exists yet, so fallback cannot duplicate a login or input.
        # Terminate any text emitted by the account's SSH rc or login wrapper.
        sys.stdout.write('\n')
        emit('available', hello)
        if sys.stdin.buffer.readline(32) != b'start\n':
            return
    child, terminal = pty.fork()
    if child == 0:
        os.environ['TERM'] = 'xterm-256color'
        if interactive:
            # sshd gives this helper pipes. Its child owns the real terminal,
            # so publish the fresh slave before Bash reads any site profile.
            os.environ['SSH_TTY'] = os.ttyname(0)
            resize(0, cols, rows)
        if interactive and not command:
            import pwd
            shell = pwd.getpwuid(os.getuid()).pw_shell or '/bin/sh'
            os.execl(shell, '-'+os.path.basename(shell))
        os.execl('/bin/sh', 'sh', '-c', command)
    resize(terminal, cols, rows)
    ticket = SharedPromptTicket(child, command) if interactive else None
    emit('ready', True)
    tail = b''
    control = bytearray()
    usable = not interactive
    import pwd
    try:
        login_user = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        login_user = ''
    sudo_login = None
    wait_for = source = target = command_echo = ''
    paste_used = False
    if not interactive and re.match(r"^exec '(?:/[^']*/)?sudo'(?: |$)", command):
        sudo_login = login_user
    run_input = RunInput()
    last = False
    deadline = time.monotonic()+120
    def challenge():
        return (waiting(terminal, tail, usable and time.monotonic() < deadline, wait_for, command_echo) and
                credential_matches(tail, sudo_login, wait_for, source, target, login_user))
    try:
        while True:
            readers = [terminal, 0] + ([run_input.master] if run_input.master is not None else [])
            active, _, _ = select.select(readers, [], [], 0.25 if usable and tail else None)
            if terminal in active:
                try:
                    out = os.read(terminal, 32768)
                except OSError:
                    break
                if not out:
                    break
                tail = (tail+out)[-4096:]
                emit('out', base64.b64encode(out).decode('ascii'))
            if run_input.master in active:
                # Input echo belongs on the owner's display, never in the model's prompt matcher.
                echoed = os.read(run_input.master, 32768)
                if echoed:
                    emit('inputEcho', base64.b64encode(echoed).decode('ascii'))
            if 0 in active:
                block = os.read(0, 65536)
                if not block:
                    break
                control.extend(block)
                if len(control) > 512 * 1024:
                    break
                while b'\n' in control:
                    line, _, rest = control.partition(b'\n')
                    control = bytearray(rest)
                    op, arg = json.loads(line)
                    if op == 'runInput' and interactive:
                        serial, action, run_id, data = arg
                        if action == 'open':
                            result = run_input.open(run_id, cols, rows)
                        elif action == 'close':
                            if run_input.run_id == run_id:
                                run_input.close()
                            result = True
                        elif action == 'state':
                            result = run_input.accepts_reply(run_id)
                        elif action in ('owner', 'reply'):
                            result = run_input.reply(run_id, data, owner=action == 'owner')
                        else:
                            result = False
                        emit('runInput', [serial, result])
                    elif op == 'identity' and interactive:
                        serial, pid = arg
                        emit('identity', [serial, foreground_shell(terminal) if pid is None else foreground_identity(terminal, pid)])
                    elif op == 'begin' and interactive:
                        ticket.open()
                        data, wait_for, source, target = arg
                        raw = base64.b64decode(data, validate=True)
                        if wait_for and (not valid_text(wait_for, 128) or not wait_for.strip() or source not in ('login','target')):
                            raise ValueError('invalid wait configuration')
                        command_echo = raw.decode('utf8').strip()
                        tail = b''
                        paste_used = False
                        usable = True
                        deadline = time.monotonic() + 120
                        sudo_login = login_user if re.match(rb'^\s*(?:/[^ ]*/)?sudo(?:\s|$)', raw) else None
                        write_all(terminal, raw)
                    elif op == 'end' and interactive:
                        ticket.close()
                        usable = False
                    elif op == 'input':
                        usable = False
                        raw = base64.b64decode(arg, validate=True)
                        if any(x in raw for x in (b'\r', b'\n', b'\x03', b'\x04')):
                            paste_used = False
                        tail = b''
                        write_all(terminal, raw)
                    elif op == 'resize':
                        cols, rows = arg
                        resize(terminal, cols, rows)
                        if run_input.slave is not None:
                            resize(run_input.slave, cols, rows)
                    elif op == 'password' or (op == 'paste' and interactive):
                        # File channels submit once. Interactive channels can
                        # outlive a timed-out request and need correlated receipts.
                        if interactive:
                            serial, arg = arg
                        raw = base64.b64decode(arg, validate=True)
                        secret = raw.decode('utf8')
                        # Pasting is an explicit owner action in the current
                        # authenticator, including one launched by hand.
                        eligible = not paste_used and valid_text(secret, 4095)
                        if op == 'paste':
                            accepted = eligible and bool(ansi.sub(b'', tail).strip()) and password_reader(terminal)
                        else:
                            accepted = eligible and challenge()
                        usable = False
                        if accepted:
                            paste_used = True
                            tail = b''
                            write_all(terminal, raw if op == 'paste' else raw+b'\n')
                        emit('receipt', [serial, accepted] if interactive else accepted)
            if usable and time.monotonic() >= deadline:
                usable = False
            now = challenge()
            if now != last:
                emit('canSend', now)
                last = now
    finally:
        run_input.close()
        if ticket is not None:
            ticket.close()
        os.close(terminal)
        try:
            os.kill(child, signal.SIGHUP)
        except ProcessLookupError:
            pass

if __name__ == '__main__':
    main(*sys.argv[1:])
