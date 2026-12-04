"""Exercise the exact human SFTP path independently of the sshd's PTY policy."""
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
from ssh_worker import Remote, initialize

settings = json.load(sys.stdin)
initialize()
remote = Remote(settings["target"])
relative = settings["relative"]
sample = base64.b64encode(b"contents\x00" * 33000).decode()
path = relative + "/notes.txt"
remote.file_op("write", {"path": path, "data": sample}, False)
assert remote.file_op("read", {"path": path}, False)["data"] == sample
assert any(entry["name"] == "notes.txt" for entry in remote.file_op("list", {"path": relative}, False)["entries"])
for action, badpath in (("write", path), ("read", relative + "/outside.txt"), ("read", "../oops")):
    try:
        remote.file_op(action, {"path": badpath, "data": sample}, False)
    except (ValueError, OSError):
        continue
    raise AssertionError("unexpected file access")
