# This program runs on the remote node before an interactive SSH shell starts.
import hashlib
import json
import sys

length = int(sys.argv[1])
if not 0 < length <= 131072:
    sys.exit(1)
payload = sys.stdin.buffer.read(length)
if len(payload) != length or hashlib.sha256(payload).hexdigest() != sys.argv[2]:
    sys.exit(1)
guard, startup, cols, rows, hello = json.loads(payload)
scope = {'__name__': 'dsh_terminal_guard', 'guard_source': guard.encode('utf8')}
exec(compile(guard, '<dsh-terminal-guard>', 'exec'), scope)
scope['main'](startup, cols, rows, interactive=True, hello=hello)
