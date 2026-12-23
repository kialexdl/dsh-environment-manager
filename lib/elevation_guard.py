"""Guard private password entry and task-bound keyboard input on a Linux PTY."""
import base64
from collections import namedtuple
import fcntl
import json
import os
import pty
import re
import select
import signal
import stat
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

# A raw editor and a password reader may both disable echo. Refuse credentials
# and nested shells even when their mode resembles an interactive application.
private_line = re.compile(
    r'(?:pass(?:word|phrase)(?:\s+for\s+[^:：\n]{1,120})?|passwort|mot de passe|contraseña|'
    r'one[- ]time (?:code|password)|verification code|密[码碼]|口令|验证码)\s*[:：?？]?\s*$', re.I)
private_program = re.compile(
    r'^(?:.*sh(?:[0-9.]+)?|busybox|su|sudo(?:edit)?|doas|runuser|pkexec|login|passwd|'
    r'chpasswd|chage|pinentry(?:-.*)?|ssh-agent|ssh-add|gpg-agent)$', re.I)
Process = namedtuple('Process', 'parent group session tty foreground start device inode threads name')
KeyTarget = namedtuple('KeyTarget', 'mode shell uid owner chain device inode attrs only_interrupt')

def keyboard_process(pid, uid):
    """Kernel process identity. Never trust an application title or its argv."""
    path = '/proc/%d/' % pid
    with open(path+'stat', 'rb') as source:
        fields = source.read().rsplit(b') ', 1)[1].split()
    if fields[0] in (b'Z', b'X', b'T', b't'):
        raise ValueError()
    with open(path+'status', 'rb') as source:
        uids = next((line.split()[1:] for line in source if line.startswith(b'Uid:')), ())
    if [int(value) for value in uids] != [uid]*4:
        raise ValueError()
    exe = os.stat(path+'exe')
    name = os.path.basename(os.readlink(path+'exe'))
    if name.endswith(' (deleted)'):
        raise ValueError()
    return Process(*map(int, fields[1:6]), int(fields[19]), exe.st_dev, exe.st_ino, int(fields[17]), name)

def blocking_call(pid, waiting_for=None):
    """Check a Linux blocking read(0) or a launcher waiting for one exact child.

    A canonical PTY can queue whole commands for Bash if the child never reads.
    No syscall proof on this kernel means interrupt-only for canonical input.
    """
    arch = os.uname().machine
    if arch in ('x86_64', 'amd64'):
        read, wait4 = 0, 61
    elif arch in ('aarch64', 'riscv64', 'loongarch64'):
        read, wait4 = 63, 260
    elif arch in ('i386', 'i486', 'i586', 'i686', 'armv6l', 'armv7l', 's390x', 'ppc64le', 'ppc64'):
        read, wait4 = 3, 114
    else:
        return False
    expected = (read, 0) if waiting_for is None else (wait4, waiting_for)
    try:
        with open('/proc/%d/syscall' % pid, 'rb') as source:
            call = source.read().split()
        return len(call) >= 3 and (int(call[0]), int(call[1], 0)) == expected
    except (OSError, ValueError):
        return False

class TaskKeyboard:
    """One single-use proof per live foreground target, held by this guard."""
    def __init__(self, terminal, run_input):
        self.terminal = terminal
        self.run_input = run_input
        self.reset()

    def reset(self):
        self.run_id = self.proof = self.target = None

    def inspect(self, run_id, data, tail):
        if (not isinstance(run_id, str) or not re.fullmatch(r'[0-9a-f]{32}', run_id) or
                self.run_id not in (None, run_id) or not isinstance(data, dict)):
            return {'reason': '前台任务已变化'}
        mode, shell, uid = data.get('mode'), data.get('shellPid'), data.get('uid')
        if (type(shell) is not int or not 0 < shell <= 0x7fffffff or type(uid) is not int or
                not 0 <= uid < 0xffffffff or mode not in ('native', 'isolated')):
            return {'reason': '未核实当前命令行和账号'}
        if private_line.search(current_line(tail.rstrip(b'\r\n'))):
            return {'reason': '疑似私密输入，请在共享终端处理'}
        isolated = mode == 'isolated'
        if self.run_input.run_id != (run_id if isolated else None):
            return {'reason': '当前输入通道与任务不匹配'}
        dest = self.run_input.master if isolated else self.terminal
        group = os.tcgetpgrp(self.terminal)
        if group <= 0 or group == shell:
            return {'reason': '未发现独立的前台程序，不能向命令行发送按键'}
        owner = keyboard_process(shell, uid)
        if owner.name != 'bash' or not owner.tty or owner.foreground != group:
            return {'reason': '前台进程、终端或账号与本次任务不匹配'}
        if any(p != group and os.getpgid(p) == group for p in process_children(shell)):
            return {'reason': '无法确定唯一的前台输入程序'}
        # A launcher may be waiting for its editor. Follow only an unambiguous
        # single-threaded wait4(child) chain, never a pipeline or nested shell.
        parent, pid, chain = shell, group, []
        for _ in range(4):
            child = keyboard_process(pid, uid)
            if child[:5] != (parent, group, owner.session, owner.tty, group):
                return {'reason': '前台进程与原终端不匹配'}
            if private_program.fullmatch(child.name):
                return {'reason': '前台可能为命令行或认证程序，请在共享终端核对'}
            chain.append((pid, child))
            children = [p for p in process_children(pid) if os.getpgid(p) == group]
            if not children:
                break
            if len(children) != 1 or child.threads != 1 or not blocking_call(pid, children[0]):
                return {'reason': '未核实上级进程正在等待唯一的前台程序'}
            parent, pid = pid, children[0]
        else:
            return {'reason': '前台进程嵌套过深，无法确认按键接收方'}
        stdin = os.stat('/proc/%d/fd/0' % pid)
        same_tty = (os.path.samestat(stdin, os.fstat(self.run_input.slave)) if isolated
                    else stdin.st_rdev == owner.tty)
        if not stat.S_ISCHR(stdin.st_mode) or not same_tty:
            return {'reason': '程序的标准输入未连接到本次任务终端'}
        attrs = termios.tcgetattr(dest)
        echo = bool(attrs[3] & termios.ECHO)
        canonical = bool(attrs[3] & termios.ICANON)
        if canonical and not echo:
            return {'reason': '程序已关闭输入回显，请在共享终端处理私密输入'}
        only_interrupt = canonical and not isolated and not blocking_call(pid)
        if only_interrupt and not (attrs[3] & termios.ISIG and attrs[6][termios.VINTR] == b'\x03'):
            return {'reason': '未确认前台程序正在读取终端，无法安全发送中断键'}
        target = KeyTarget(mode, shell, uid, owner, chain, stdin.st_dev, stdin.st_ino, attrs, only_interrupt)
        # Expose only the executable basename, never argv, environment or a path.
        program = child.name if re.fullmatch(r'[a-zA-Z0-9_.+-]{1,128}', child.name) else None
        return {'target': target, 'pid': pid, 'program': program, 'echo': echo, 'canonical': canonical,
                'interruptOnly': only_interrupt}

    def state(self, run_id, data, tail):
        try:
            result = self.inspect(run_id, data, tail)
        except (OSError, ValueError, IndexError, KeyError, TypeError, termios.error):
            result = {'reason': '无法从远端 /proc 核实前台程序和输入通道，请在共享终端处理'}
        target = result.pop('target', None)
        if target is None:
            self.target = self.proof = None
        else:
            if target != self.target:
                self.target, self.run_id, self.proof = target, run_id, os.urandom(16).hex()
            result['proof'] = self.proof
            if result['interruptOnly']:
                result['reason'] = '未从 /proc 核实程序正在读取标准输入，当前仅可单独发送 Ctrl+C'
        return result

    def send(self, run_id, data, tail):
        if (not self.proof or not isinstance(data, dict) or data.get('proof') != self.proof or
                run_id != self.run_id):
            return False
        target = self.target
        self.proof = self.target = None
        try:
            raw = base64.b64decode(data.get('bytes'), validate=True)
            if (not 0 < len(raw) <= 1024 or b'\r' in raw[:-1] or b'\n' in raw or
                    (len(raw) != 1 and any(k in raw for k in (b'\x03', b'\x04', b'\x1a')))):
                return False
            now = self.inspect(run_id, data, tail)
            if now.get('target') != target or (now['interruptOnly'] and raw != b'\x03'):
                return False
            dest = self.run_input.master if data['mode'] == 'isolated' else self.terminal
            attrs = termios.tcgetattr(dest)
            if attrs != target.attrs:
                return False
            # Signal keys belong to the controlling terminal, even if stdin
            # was redirected. When a raw app disables ISIG it reads them itself.
            if attrs[3] & termios.ISIG and raw in (b'\x03', b'\x1a'):
                dest = self.terminal
                actual = termios.tcgetattr(dest)
                key = termios.VINTR if raw == b'\x03' else termios.VSUSP
                if not actual[3] & termios.ISIG or actual[6][key] != raw:
                    return False
            blocking = os.get_blocking(dest)
            try:
                if blocking:
                    os.set_blocking(dest, False)
                group = target.owner.foreground
                # A scan of /proc can take time on a busy host. Recheck the
                # actual recipient, including exec in place, just before write.
                if keyboard_process(now['pid'], target.uid) != target.chain[-1][1]:
                    return False
                if raw != b'\x03' and select.select([self.terminal], [], [], 0)[0]:
                    return False  # unread output could contain a private prompt
                if os.getpgid(now['pid']) != group or os.tcgetpgrp(self.terminal) != group:
                    return False
                # Exactly one write: a partial sequence is never retried on a
                # potentially different recipient.
                count = os.write(dest, raw)
                return True if count == len(raw) else ('partial' if count else False)
            finally:
                if blocking:
                    os.set_blocking(dest, True)
        except (OSError, ValueError, IndexError, KeyError, TypeError, termios.error):
            return False

def owns_shell(terminal, data):
    if not isinstance(data, dict) or data.get('uid') != os.geteuid():
        return False
    identity = foreground_identity(terminal, data.get('shellPid'))
    return bool(identity and identity['effectiveUid'] == os.geteuid())


class SwitchedShell:
    """Private, short-lived rendezvous for a managed Bash under su.

    The guard that owns the inner PTY can verify its children without
    cross-UID access to their /proc/*/exe, fd/0 or syscall. Only the pipe
    names exist on disk; both are removed before any code or input is sent.
    """
    def __init__(self, terminal):
        self.terminal = terminal
        self.reader = self.writer = self.directory = None
        self.buf = bytearray()
        self.deadline = 0

    def unlink(self):
        if self.directory is None:
            return
        for name in ('up', 'down'):
            try:
                os.unlink(name, dir_fd=self.directory)
            except OSError:
                pass
        try:
            if os.path.samestat(os.stat(self.path, follow_symlinks=False), os.fstat(self.directory)):
                os.rmdir(self.path)
        except OSError:
            pass
        os.close(self.directory)
        self.directory = None

    def close(self):
        self.unlink()
        for fd in (self.reader, self.writer):
            if fd is not None:
                os.close(fd)
        self.reader = self.writer = None
        self.buf.clear()

    def prepare(self, run_id, data):
        import pwd
        if not globals().get('guard_source') or not owns_shell(self.terminal, data):
            return None
        self.close()
        self.reservation = run_id
        self.parent_shell = data['shellPid']
        try:
            self.uid = pwd.getpwnam(data['user']).pw_uid
            if os.geteuid() not in (0, self.uid) and self.uid != 0:
                return None
            address = os.urandom(20).hex()
            self.path = '/tmp/.dsh-pty-'+address
            os.mkdir(self.path, 0o700)
            self.directory = os.open(self.path, os.O_DIRECTORY | os.O_NOFOLLOW)
            for name in ('up', 'down'):
                os.mkfifo(name, 0o600, dir_fd=self.directory)
                os.chmod(name, 0o600, dir_fd=self.directory)
            self.reader = os.open('up', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=self.directory)
            if os.geteuid() == 0 and self.uid != 0:
                for name in ('up', 'down'):
                    os.chown(name, self.uid, -1, dir_fd=self.directory, follow_symlinks=False)
                # Target may traverse, never replace or list the entries.
                os.fchmod(self.directory, 0o711)
            self.deadline = time.monotonic()+125
            return {'address': address, 'pid': os.getpid()}
        except (OSError, ValueError, TypeError, KeyError):
            self.close()
            return None

    def foreground(self, pid):
        try:
            group = os.tcgetpgrp(self.terminal)
            if group <= 1 or group == self.parent_shell:
                return False
            in_group = False
            for _ in range(64):
                if pid <= 1:
                    break
                if pid == self.parent_shell:
                    return in_group and os.tcgetpgrp(self.terminal) == group
                if pid == group:
                    in_group = True
                with open('/proc/%d/stat' % pid, 'rb') as src:
                    pid = int(src.read().rsplit(b') ', 1)[1].split()[1])
        except (OSError, ValueError, IndexError, termios.error):
            pass
        return False

    def accept(self, cols, rows):
        try:
            pid = int(os.read(self.reader, 32))
            with open('/proc/%d/status' % pid, 'rb') as status:
                uids = next((line.split()[1:] for line in status if line.startswith(b'Uid:')), ())
            if ([int(v) for v in uids] != [self.uid]*4 or not self.foreground(pid) or
                    time.monotonic() >= self.deadline):
                raise ValueError()
            self.writer = os.open('down', os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=self.directory)
            self.unlink()
            self.pid = pid
            self.write(struct.pack('!III', len(guard_source), cols, rows)+guard_source)
            return True
        except (OSError, ValueError):
            self.close()
            return False

    def receive(self):
        block = os.read(self.reader, 65536)
        if not block:
            self.close()
            return
        self.buf.extend(block)
        while b'\n' in self.buf:
            line, _, self.buf = self.buf.partition(b'\n')
            op, value = json.loads(line)
            # Identity always comes from the original login's /proc view.
            if op in ('out', 'inputEcho', 'runInput', 'canSend', 'receipt'):
                emit(op, value)
        if len(self.buf) > 65536:
            raise ValueError('invalid inner terminal frame')

    def write(self, data):
        if not self.foreground(self.pid):
            raise ValueError('switched terminal no longer in foreground')
        until = time.monotonic()+5
        view = memoryview(data)
        while view:
            if not select.select([], [self.writer], [], max(0, until-time.monotonic()))[1]:
                raise TimeoutError()
            view = view[os.write(self.writer, view):]


def main(command, cols, rows, launcher='', interactive=False, hello=None, nested=False):
    if launcher and not trusted_launcher(launcher):
        return

    if interactive and not nested:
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
        if nested:
            os.execl('/bin/bash', 'bash', '--noprofile', '--norc', '-pc', command)
        if interactive and not command:
            import pwd
            shell = pwd.getpwuid(os.getuid()).pw_shell or '/bin/sh'
            os.execl(shell, '-'+os.path.basename(shell))
        os.execl('/bin/sh', 'sh', '-c', command)
    resize(terminal, cols, rows)
    ticket = SharedPromptTicket(child, command) if interactive else None
    switched = SwitchedShell(terminal)
    if not nested:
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
    keyboard = TaskKeyboard(terminal, run_input)
    last = False
    deadline = time.monotonic()+120
    def challenge():
        return (waiting(terminal, tail, usable and time.monotonic() < deadline, wait_for, command_echo) and
                credential_matches(tail, sudo_login, wait_for, source, target, login_user))
    def outputs():
        return [terminal] + ([run_input.master] if run_input.master is not None else [])

    def forward_output(active):
        nonlocal tail
        if terminal in active:
            try:
                out = os.read(terminal, 32768)
            except OSError:
                return False
            if not out:
                return False
            tail = (tail+out)[-4096:]
            emit('out', base64.b64encode(out).decode('ascii'))
        if run_input.master in active:
            # Echo belongs on the owner's display, never in the model's prompt matcher.
            echoed = os.read(run_input.master, 32768)
            if echoed:
                emit('inputEcho', base64.b64encode(echoed).decode('ascii'))
        return True

    def drain_owner():
        # This frame follows the last write on the same ordered stream. Emit
        # pending PTY echo before acknowledging handback. Do not wait forever
        # for a quiet interval in a continually repainting program.
        until = time.monotonic() + 0.25
        while time.monotonic() < until:
            active, _, _ = select.select(outputs(), [], [], 0.04)
            if not active:
                break
            if not forward_output(active):
                return False
        return True

    try:
        while True:
            if switched.directory is not None and time.monotonic() >= switched.deadline:
                switched.close()
            channel = switched.reader
            readers = outputs() + [0] + ([channel] if channel else [])
            timeout = 0.25 if (usable and tail) or switched.directory is not None else None
            active, _, _ = select.select(readers, [], [], timeout)
            if channel and channel in active:
                if switched.writer is not None:
                    switched.receive()
                    if switched.reader is None:
                        emit('canSend', False)
                elif switched.accept(cols, rows):
                    keyboard.reset()
                    usable = last = False
                    tail = b''
                    if ticket:
                        ticket.close()
                    emit('canSend', False)
            if not forward_output(active):
                break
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
                    if switched.writer is not None and op != 'identity':
                        if op == 'resize':
                            cols, rows = arg
                            resize(terminal, cols, rows)
                        try:
                            switched.write(line+b'\n')
                        except (OSError, ValueError):
                            # An exit may race a resize or a state query. Never
                            # replay a failed child frame into the parent Bash.
                            switched.close()
                            emit('canSend', False)
                            if op == 'runInput':
                                emit('runInput', [arg[0], None])
                            elif op in ('password', 'paste'):
                                emit('receipt', [arg[0], False])
                        continue
                    if op in ('input', 'begin', 'end', 'password', 'paste'):
                        keyboard.reset()
                    if op == 'runInput' and interactive:
                        serial, action, run_id, data = arg
                        if action in ('open', 'close', 'owner', 'reply'):
                            keyboard.reset()
                        if action == 'prepareSwitch':
                            result = switched.prepare(run_id, data)
                        elif action == 'cancelSwitch':
                            if switched.directory is not None and switched.reservation == run_id:
                                switched.close()
                            result = True
                        elif action == 'open':
                            result = None
                            if owns_shell(terminal, data):
                                result = run_input.open(run_id, cols, rows)
                        elif action == 'close':
                            if run_input.run_id == run_id:
                                run_input.close()
                            result = True
                        elif action == 'state':
                            result = run_input.accepts_reply(run_id)
                        elif action in ('owner', 'reply'):
                            result = run_input.reply(run_id, data, owner=action == 'owner')
                        elif action == 'drainOwner':
                            keyboard.reset()
                            result = drain_owner()
                        elif action == 'keyboardState':
                            result = keyboard.state(run_id, data, tail)
                        elif action == 'keyboardSend':
                            result = keyboard.send(run_id, data, tail)
                            if result:
                                usable = False
                                tail = b''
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
                        if switched.directory is not None:
                            switched.close()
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
        switched.close()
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
