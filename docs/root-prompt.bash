# Source this administrator-owned file from the end of root's interactive
# Bash startup. It runs inside the existing shell and installs no files.
[[ $- == *i* && ${EUID-} == 0 && -x /usr/bin/python3 ]] || return 0

# sudo commonly removes arbitrary environment variables. Find only the
# original managed Bash ancestor, including across sudo's dedicated PTY.
# Treat its marker as data. Never source or evaluate a caller-supplied file,
# prompt, executable or command.
__dsh_root_session=$(/usr/bin/python3 -I -S - "$$" 2>/dev/null <<'PY'
import os
import re
import stat
import sys
from pathlib import Path

pid = int(sys.argv[1])
for _ in range(48):
    with open('/proc/%d/stat' % pid, 'rb') as stream:
        pid = int(stream.read().rsplit(b') ', 1)[1].split()[1])
    if pid <= 1:
        break
    proc = Path('/proc/%d' % pid)
    name = (proc / 'comm').read_bytes().strip()
    if name in (b'sshd', b'sshd-session'):
        break
    if name not in (b'bash', b'-bash'):
        continue
    argv = (proc / 'cmdline').read_bytes().split(b'\0')
    if argv[1:4] != [b'--rcfile', b'/dev/fd/3', b'-i'] and argv[1:3] != [b'--norc', b'-i']:
        continue
    # No environment/password reads, symlink traversal or code evaluation.
    # The candidate must be a real ancestor and own both private inodes.
    uid = next(int(line.split()[2]) for line in (proc/'status').read_bytes().splitlines()
               if line.startswith(b'Uid:'))
    start = int((proc/'stat').read_bytes().rsplit(b') ',1)[1].split()[19])
    directory = '/tmp/.dsh-shared-prompt-v1-%d-%d-%d' % (uid, pid, start)
    try:
        dfd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        continue
    try:
        info = os.fstat(dfd)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            continue
        fd = os.open('session', os.O_PATH | os.O_NOFOLLOW, dir_fd=dfd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600:
                continue
            with open('/proc/self/fd/%d' % fd, 'rb') as ticket:
                token = ticket.read(41)
        finally:
            os.close(fd)
    except OSError:
        continue
    finally:
        os.close(dfd)
    if re.fullmatch(rb'[0-9a-f]{40}', token):
        print(token.decode('ascii'))
        break
PY
) || :
[[ ${#__dsh_root_session} == 40 && $__dsh_root_session != *[!0123456789abcdef]* ]] || { unset __dsh_root_session; return 0; }

__dsh_root_init() {
    # A read from a site startup script must not signal a primary prompt.
    # PS1 is expanded only later, when Bash enters its command reader.
    local attr
    attr=$(builtin declare -p PS1 2>/dev/null) || return 1
    attr=${attr#declare -}
    [[ ${attr%% *} != *r* ]] && builtin shopt -q promptvars || return 1
    [[ -o emacs || -o vi ]] || return 1
    command -p -v base64 >/dev/null && command -p -v tr >/dev/null || return 1
    # Bind a two-byte command on insertion maps only. A login hook can
    # change the active map between startup and the first prompt.
    builtin bind -m emacs-standard -x '"\C-x\C-]":__dsh_root_check' || return 1
    builtin bind -m vi-insert -x '"\C-x\C-]":__dsh_root_check' || return 1
    local prefix='\[$(__dsh_root_frame "$?" >&2)\]'
    local suffix='\[$(__dsh_root_mark >&2)\]'
    [[ $PS1 == *"$suffix"* ]] || PS1="$prefix$PS1$suffix"
    attr=$(builtin declare -p PS0 2>/dev/null) || attr=''
    attr=${attr#declare -}
    if [[ ${attr%% *} != *r* ]]; then
        local before=$'\e]633;DSH;'${__dsh_root_session}$';start\a'
        [[ ${PS0-} == *"$before"* ]] || PS0="${PS0-}$before"
    fi
}
__dsh_root_frame() {
    local status=$1 dir
    dir=$(builtin printf '%s' "$PWD" | command -p base64 | command -p tr -d '\n') || return
    # The site hook may not preserve status. Mark this frame as site-owned:
    # the client collects the authorized command's independent exit receipt.
    builtin printf '\033]633;DSH;%s;site;%d;%d;cm9vdA==;%s;%s\007' "$__dsh_root_session" "$status" "$EUID" "$dir" "$$"
}
__dsh_root_mark() {
    local mode=short
    [[ -o emacs || -o vi ]] || mode=disabled
    builtin printf '\033]633;DSH;%s;readline;%s\007' "$__dsh_root_session" "$mode"
}
__dsh_root_check() {
    local empty=0
    [[ ${READLINE_LINE+x} && -z ${READLINE_LINE-} ]] && empty=1
    builtin printf '\033]633;DSH;%s;check;%d\007' "$__dsh_root_session" "$empty" >&2
}
__dsh_shared_receipt() {
    builtin printf '\033]633;DSH;%s;result;%s;%d\007' "$__dsh_root_session" "$1" "$2" >&2
    return "$2"
}
__dsh_root_init || :
