"""Operator-only, fixed Linux file protocol. All byte paths come from JSON data."""
import base64
import binascii
import errno
import json
import os
import pwd
import re
import secrets
import stat
import sys
import tty

LIMIT = 8 * 1024 * 1024
MAX_LINE = 4 * ((LIMIT + 2) // 3) + 32768
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    pass


def account(user):
    try:
        record = pwd.getpwnam(user)
    except KeyError:
        raise Refused('IDENTITY') from None
    if (record.pw_name != user or os.getresuid() != (record.pw_uid,) * 3 or
            (record.pw_uid == 0) != (user == 'root') or not record.pw_dir.startswith('/')):
        raise Refused('IDENTITY')
    return {'effectiveUser': user, 'effectiveUid': record.pw_uid, 'home': record.pw_dir}


def path_parts(value, home):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise Refused('PATH')
    if ('\\' in value or '..' in value.split('/') or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or re.match(r'^[A-Za-z]:', value)):
        raise Refused('PATH')
    return [part for part in (value if value.startswith('/') else home + '/' + value).split('/')
            if part and part != '.']


def directory(parts):
    fd = os.open('/', DIRECTORY)
    try:
        for part in parts:
            child = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def entries(fd):
    result = []
    with os.scandir(fd) as listing:
        for entry in listing:
            if len(result) >= 4096:
                raise Refused('ENTRIES')
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            kind = ('directory' if stat.S_ISDIR(info.st_mode) else 'file' if stat.S_ISREG(info.st_mode)
                    else 'symlink' if stat.S_ISLNK(info.st_mode) else 'other')
            result.append({'name': entry.name, 'type': kind, 'size': info.st_size, 'mtime': int(info.st_mtime)})
    return sorted(result, key=lambda item: (item['type'] != 'directory', item['name']))


def download(fd, name):
    # Inspect the object without opening devices/FIFOs. Reopen only this pinned regular file.
    leaf = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        info = os.fstat(leaf)
        if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT:
            raise Refused('REGULAR')
        with open('/proc/self/fd/%d' % leaf, 'rb') as stream:
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise Refused('REGULAR')
        return {'size': len(data), 'data': base64.b64encode(data).decode('ascii')}
    finally:
        os.close(leaf)


def upload(fd, name, encoded):
    try:
        data = base64.b64decode(encoded, validate=True)
    except (TypeError, ValueError, binascii.Error):
        raise Refused('DATA') from None
    if len(data) > LIMIT:
        raise Refused('DATA')
    tmpname = None
    try:
        temp = os.open('.', os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=fd)
    except OSError as error:
        if error.errno not in (errno.EOPNOTSUPP, errno.EINVAL, errno.EISDIR, errno.ENOSYS):
            raise
        # A named fallback is safe only where other accounts cannot replace the temporary entry.
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise Refused('ATOMIC') from None
        tmpname = '.dsh-' + secrets.token_hex(16)
        temp = os.open(tmpname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=fd)
    try:
        with os.fdopen(temp, 'wb', closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(temp)
        if tmpname is None:
            os.link('/proc/self/fd/%d' % temp, name, dst_dir_fd=fd, follow_symlinks=True)
        else:
            os.link(tmpname, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        return {'size': len(data)}
    finally:
        os.close(temp)
        if tmpname is not None:
            os.unlink(tmpname, dir_fd=fd)


def operation(request, identity):
    op = request['op']
    parts = path_parts(request['path'], identity['home'])
    if op not in ('list', 'read', 'write') or (op != 'list' and not parts):
        raise Refused('PATH')
    fd = directory(parts if op == 'list' else parts[:-1])
    try:
        if op == 'list':
            value = {'entries': entries(fd)}
        elif op == 'read':
            value = download(fd, parts[-1])
        else:
            value = upload(fd, parts[-1], request.get('data'))
        return dict(value, path='/' + '/'.join(parts))
    finally:
        os.close(fd)


def main(user, nonce):
    if not re.fullmatch(r'[a-f0-9]{32}', nonce):
        return 1
    frame = 'DSH_FILES_' + nonce + ' '
    def send(obj):
        data = (frame + json.dumps(obj, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()

    # PAM can end on a partial line. Disable the inner PTY line-length cap and echo before READY.
    if os.isatty(0):
        tty.setraw(0)
    sys.stdout.buffer.write(b'\n')
    try:
        identity = account(user)
        send(dict(identity, ready=True))
    except (Refused, OSError):
        send({'error': 'IDENTITY'})
        return 1
    while True:
        line = sys.stdin.buffer.readline(MAX_LINE + 1)
        if not line:
            return 0
        if len(line) > MAX_LINE or not line.endswith(b'\n'):
            return 1
        try:
            request = json.loads(line)
            if account(user) != identity:
                raise Refused('IDENTITY')
            send(dict(identity, **operation(request, identity)))
        except Refused as error:
            send({'error': str(error)})
            if str(error) == 'IDENTITY':
                return 1
        except OSError as error:
            send({'error': {errno.EEXIST: 'EXISTS', errno.ENOENT: 'MISSING', errno.EACCES: 'PERMISSION',
                            errno.EPERM: 'PERMISSION', errno.ELOOP: 'LINK', errno.ENOTDIR: 'DIRECTORY',
                            errno.EROFS: 'READ_ONLY'}.get(error.errno, 'IO')})
        except (TypeError, ValueError, KeyError, RecursionError):
            send({'error': 'DATA'})


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
