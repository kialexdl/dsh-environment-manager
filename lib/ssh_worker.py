"""One isolated, pinned SSH session. stdin/stdout carry private JSON line frames."""
import base64
import errno
import hashlib
import hmac
import json
import os
import posixpath
import queue
import re
import socket
import stat
import sys
import threading
import time
import uuid

from native_terminal_guard import Guard

AGAIN = -37
FILE_LIMIT = 8 * 1024 * 1024
FRAME_LIMIT = 12 * 1024 * 1024
BLOCK = 32768
ALLOWED_FILES = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,110}\.(txt|log|json|csv)\Z", re.I)


def emit(**frame):
    print(json.dumps(frame, ensure_ascii=True, separators=(",", ":")), flush=True)


class ConnectionFailure(OSError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def initialize():
    # Send startup failures through the worker protocol, including a Python without _ctypes.
    global c, ssh
    if sys.version_info < (3, 9):
        raise ConnectionFailure("SSH_PYTHON", "宿主需要 Python 3.9 或以上，请检查 DSH_SSH_PYTHON")
    try:
        import ctypes as c
        import ssh_native as ssh
    except ImportError as error:
        if error.name == 'ssh_native':
            message = "插件缺少 SSH 工作进程模块 ssh_native.py，请重新安装完整插件包"
        else:
            message = "宿主 Python 无法载入 ctypes 标准库，请安装完整的 Python 3 或设置 DSH_SSH_PYTHON"
        raise ConnectionFailure("SSH_PYTHON", message) from None
    ok(ssh.init(0), "初始化宿主 libssh2")


def ok(value, action):
    if value < 0:
        raise OSError(f"{action}失败（SSH {value}）")
    return value


def b64(data):
    return base64.b64encode(data).decode("ascii")


def fingerprint(key):
    return "SHA256:" + b64(hashlib.sha256(key).digest()).rstrip("=")


def describe_key(key):
    # The SSH public-key blob starts with a length-prefixed algorithm name.
    size = int.from_bytes(key[:4], "big")
    if not 0 < size <= 128 or len(key) < 4 + size:
        raise ValueError("服务器返回了无效的主机公钥")
    name = key[4:4 + size].decode("ascii")
    if not re.fullmatch(r"[a-zA-Z0-9@._+-]+", name):
        raise ValueError("服务器主机公钥算法无效")
    return {"algorithm": name, "fingerprint": fingerprint(key)}


def pin_matches(pin, key):
    if pin.startswith("SHA256:"):
        return hmac.compare_digest(pin.rstrip("="), fingerprint(key))
    pieces = pin.split()
    if len(pieces) >= 2:
        try:
            return hmac.compare_digest(base64.b64decode(pieces[1], validate=True), key)
        except ValueError:
            pass
    return False


class HostKeyMismatch(ValueError):
    def __init__(self, key):
        super().__init__("服务器主机公钥与已保存的指纹不一致，未发送凭据")
        self.observation = describe_key(key)


def handshake(address, port):
    """Negotiate the transport and read its authenticated key exchange before user authentication."""
    try:
        sock = socket.create_connection((address, port), timeout=10)
    except socket.gaierror:
        raise ConnectionFailure("SSH_ADDRESS", "宿主无法解析目标主机地址，请核对主机名和名称解析配置") from None
    except ConnectionRefusedError:
        raise ConnectionFailure("SSH_CONNECT", "目标端口拒绝连接，请核对地址、端口和 SSH 服务监听状态") from None
    except (socket.timeout, TimeoutError):
        raise ConnectionFailure("SSH_CONNECT", "连接目标端口超时，请检查宿主到该地址的网络与防火墙") from None
    except OSError as error:
        if error.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            raise ConnectionFailure("SSH_CONNECT", "宿主无法到达目标主机，请检查路由和网络连通性") from None
        raise ConnectionFailure("SSH_CONNECT", f"宿主无法连接目标端口（系统错误 {error.errno}）") from None
    sock.setblocking(True)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    session = ssh.session_init_ex(None, None, None, None)
    if not session:
        sock.close()
        raise OSError("无法分配 SSH 会话")
    try:
        ssh.session_set_timeout(session, 12000)
        rc = ssh.session_handshake(session, sock.fileno())
        if rc < 0:
            if rc in (-5, -8, -17, -33, -51):
                reason = "密钥交换失败，请检查服务器和宿主 libssh2 的算法兼容性"
            elif rc in (-9, -30):
                reason = "等待协议协商超时，请核对 SSH 端口及服务状态"
            elif rc in (-2, -3, -7, -13, -14, -43):
                reason = "对端未完成 SSH 协商，请核对端口是否提供 SSH 服务及连接是否被关闭"
            else:
                reason = "协议协商失败，请检查 SSH 服务日志"
            raise ConnectionFailure("SSH_HANDSHAKE", f"{reason}（libssh2 {rc}）")
        length = ssh.SZ()
        kind = ssh.I()
        pointer = ssh.session_hostkey(session, c.byref(length), c.byref(kind))
        if not pointer or not length.value:
            raise ValueError("服务器没有提供主机公钥")
        return sock, session, c.string_at(pointer, length.value)
    except Exception:
        ssh.session_free(session)
        sock.close()
        raise


def disconnect(sock, session):
    ssh.session_disconnect_ex(session, 11, b"Session ended", b"")
    ssh.session_free(session)
    sock.close()


class Remote:
    def __init__(self, target, terminal_type=None):
        terminal_type = terminal_type if terminal_type is not None else target.get("terminalType", "bash")
        if terminal_type not in ("bash", "vrp") or target.get("terminalType", terminal_type) != terminal_type:
            raise ValueError("终端类型无效或与目标不一致")
        self.device_shell = terminal_type == "vrp"
        self.sock, self.session, key = handshake(target["address"], target["port"])
        if not pin_matches(target["hostKey"], key):
            disconnect(self.sock, self.session)
            raise HostKeyMismatch(key)
        self.guard = None
        self.shell = self.sftp = None
        self.home = None
        self.files = {}
        self.exchange = None
        self.next_keepalive = time.monotonic() + 25
        try:
            self.authenticate(target)
        except Exception:
            disconnect(self.sock, self.session)
            raise

    def authenticate(self, target):
        user = target["user"].encode()
        cred = target["credential"]
        if cred["type"] == "key":
            private = cred["privateKey"].encode()
            passphrase = (cred.get("passphrase") or "").encode() or None
            result = ssh.userauth_publickey_frommemory(
                self.session, user, len(user), None, 0, private, len(private), passphrase)
        elif cred["type"] == "password":
            password = cred["password"].encode()
            result = ssh.userauth_password_ex(self.session, user, len(user), password, len(password), None)
        else:
            raise ValueError("未知的登录凭据类型")
        ok(result, "SSH 身份认证")
        ssh.keepalive_config(self.session, 1, 25)

    def channel(self):
        result = ssh.channel_open_ex(self.session, b"session", 7, 2 * 1024 * 1024, BLOCK, None, 0)
        if not result:
            raise OSError(f"SSH 通道建立失败（{ssh.session_last_errno(self.session)}）")
        return result

    def create_shell(self, size):
        # Guard.open itself sends exec. A VRP connection cannot survive that probe.
        if not self.device_shell:
            guard = Guard(self, ssh, emit)
            channel = guard.open(size)
            if channel:
                self.guard = guard
                return channel
        channel = self.channel()
        try:
            ok(ssh.channel_request_pty_ex(channel, b"xterm-256color", 14, None, 0,
                                         size["cols"], size["rows"], 0, 0), "分配终端")
            if not self.device_shell and size.get("startup"):
                cmd = size["startup"].encode()
                ok(ssh.channel_process_startup(channel, b"exec", 4, cmd, len(cmd)), "启动交互终端")
            else:
                ok(ssh.channel_process_startup(channel, b"shell", 5, None, 0), "启动终端")
            return channel
        except Exception:
            # A refused device shell can leave the session channel open without
            # acknowledging CHANNEL_CLOSE. Do not spend the entire login timeout
            # waiting for a peer we are about to disconnect.
            if self.device_shell:
                ssh.session_set_blocking(self.session, 0)
            ssh.channel_free(channel)
            raise

    def drain_once(self, ch, stream):
        block = c.create_string_buffer(BLOCK)
        rc = ssh.channel_read_ex(ch, stream, block, BLOCK)
        if rc == AGAIN:
            return b""
        ok(rc, "读取通道")
        return block.raw[:rc]

    def pump(self):
        if self.shell:
            ssh.session_set_blocking(self.session, 0)
            try:
                for _ in range(16):
                    stdout, stderr = self.drain_once(self.shell, 0), self.drain_once(self.shell, 1)
                    output = stdout if self.guard else stdout + stderr
                    if not output:
                        if ssh.channel_eof(self.shell):
                            return False
                        break
                    if self.guard:
                        self.guard.feed(output)
                    else:
                        emit(event="output", data=b64(output))
            finally:
                ssh.session_set_blocking(self.session, 1)
        if time.monotonic() >= self.next_keepalive:
            next_check = ssh.I()
            ok(ssh.keepalive_send(self.session, c.byref(next_check)), "连接保活")
            self.next_keepalive = time.monotonic() + max(next_check.value, 2)
        return True

    def file_error(self, action):
        raise OSError(f"{action}失败（SFTP {ssh.sftp_last_error(self.sftp)}）")

    def start_files(self):
        if self.sftp:
            return
        self.sftp = ssh.sftp_init(self.session)
        if not self.sftp:
            raise OSError("服务器未提供 SFTP 文件传输服务")
        buf = c.create_string_buffer(8192)
        n = ssh.sftp_symlink_ex(self.sftp, b".", 1, buf, len(buf), 2)
        if n <= 0:
            self.file_error("获取远端主目录")
        self.home = buf.raw[:n].decode()

    def lstat(self, path, missing=False):
        attrs = ssh.Attributes()
        p = path.encode()
        rc = ssh.sftp_stat_ex(self.sftp, p, len(p), 1, c.byref(attrs))
        if rc:
            if missing and ssh.sftp_last_error(self.sftp) in (2, 10):
                return None
            self.file_error("读取路径信息")
        if not attrs.flags & 4:
            raise OSError("服务器未报告文件类型")
        return attrs

    def safe_path(self, relative, missing=False):
        if not isinstance(relative, str) or len(relative) > 2048 or relative.startswith("/") or "\\" in relative:
            raise ValueError("请使用主目录内的相对路径")
        parts = [p for p in relative.split("/") if p not in ("", ".")]
        if any(p == ".." or any(ord(ch) < 32 or ord(ch) == 127 for ch in p) for p in parts):
            raise ValueError("无效的相对路径")
        current = self.home
        for i, part in enumerate(parts):
            current = posixpath.join(current, part)
            attr = self.lstat(current, missing and i == len(parts) - 1)
            if attr and (stat.S_ISLNK(attr.mode) or
                         (i != len(parts) - 1 and not stat.S_ISDIR(attr.mode))):
                raise ValueError("路径中包含链接或无效目录")
        return current

    def open_file(self, path, flags, directory=False):
        p = path.encode()
        handle = ssh.sftp_open_ex(self.sftp, p, len(p), flags, 0o600, int(directory))
        if not handle:
            self.file_error("打开目录" if directory else "打开文件")
        return handle

    def listing(self, path):
        if not stat.S_ISDIR(self.lstat(path).mode):
            raise ValueError("目标并非目录")
        handle = self.open_file(path, 0, True)
        result = []
        try:
            name = c.create_string_buffer(8192)
            attrs = ssh.Attributes()
            while True:
                n = ssh.sftp_readdir_ex(handle, name, len(name), None, 0, c.byref(attrs))
                if n < 0:
                    self.file_error("读取目录")
                if not n:
                    break
                filename = name.raw[:n].decode(errors="replace")
                if filename in (".", ".."):
                    continue
                if len(result) >= 4096:
                    raise ValueError("此目录超过 4096 个条目，请选择子目录")
                mode = attrs.mode
                kind = "directory" if stat.S_ISDIR(mode) else "file" if stat.S_ISREG(mode) else "symlink" if stat.S_ISLNK(mode) else "other"
                result.append({"name": filename, "type": kind, "size": attrs.size, "mtime": attrs.mtime})
        finally:
            ssh.sftp_close_handle(handle)
        return sorted(result, key=lambda item: (item["type"] != "directory", item["name"]))

    def download(self, path):
        attrs = self.lstat(path)
        if not stat.S_ISREG(attrs.mode) or attrs.size > FILE_LIMIT:
            raise ValueError("只能下载 8 MiB 以内的普通文件")
        handle = self.open_file(path, 1)
        buf = c.create_string_buffer(BLOCK)
        result = bytearray()
        try:
            while True:
                n = ssh.sftp_read(handle, buf, len(buf))
                if n < 0:
                    self.file_error("下载")
                if not n:
                    break
                result.extend(buf.raw[:n])
                if len(result) > FILE_LIMIT:
                    raise ValueError("文件超过 8 MiB")
        finally:
            ssh.sftp_close_handle(handle)
        return bytes(result)

    def upload(self, path, data):
        if len(data) > FILE_LIMIT or self.lstat(path, True) is not None:
            raise ValueError("文件超过 8 MiB 或目标文件已存在")
        temp = posixpath.join(posixpath.dirname(path), ".dsh-" + uuid.uuid4().hex).encode()
        dest = path.encode()
        handle = self.open_file(temp.decode(), 2 | 8 | 32)
        try:
            try:
                offset = 0
                while offset < len(data):
                    chunk = data[offset:offset + BLOCK]
                    n = ssh.sftp_write(handle, chunk, len(chunk))
                    if n <= 0:
                        self.file_error("上传")
                    offset += n
            finally:
                ok(ssh.sftp_close_handle(handle), "关闭上传文件")
            # SFTP v3's standard (no flags) rename refuses an existing destination.
            if ssh.sftp_rename_ex(self.sftp, temp, len(temp), dest, len(dest), 0):
                self.file_error("提交上传文件")
        finally:
            ssh.sftp_unlink_ex(self.sftp, temp, len(temp))

    def create_exchange(self):
        if self.exchange:
            return
        base = self.safe_path("dsh-exchange", True)
        encoded = base.encode()
        if self.lstat(base, True) is None:
            ssh.sftp_mkdir_ex(self.sftp, encoded, len(encoded), 0o700)
        attrs = self.lstat(base)
        if not stat.S_ISDIR(attrs.mode) or attrs.mode & 0o022:
            raise ValueError("远端 dsh-exchange 必须是当前账号私有且不可被他人写入的目录")
        exchange = "dsh-exchange/" + uuid.uuid4().hex
        p = self.safe_path(exchange, True).encode()
        ok(ssh.sftp_mkdir_ex(self.sftp, p, len(p), 0o700), "创建独立交换目录")
        self.exchange = exchange

    def file_op(self, op, payload, managed):
        self.start_files()
        name = payload.get("path", ".")
        if managed:
            if op == "list":
                if name not in ("", "."):
                    raise ValueError("交换目录为单层")
                return {"path": ".", "entries": [{"name": n, "type": "file", "size": v[1]} for n, v in sorted(self.files.items())]}
            if not isinstance(name, str) or not ALLOWED_FILES.fullmatch(name):
                raise ValueError("交换文件仅支持字母数字文件名和 txt/log/json/csv")
            if op == "read" and name not in self.files:
                raise PermissionError("文件尚未发布到本对话的交换目录")
            if op == "write":
                self.create_exchange()
            relative = self.exchange + "/" + name
        else:
            relative = name
        path = self.safe_path(relative, op == "write")
        if op == "list":
            return {"path": posixpath.relpath(path, self.home), "entries": self.listing(path)}
        if op == "read":
            data = self.download(path)
            if managed and not hmac.compare_digest(hashlib.sha256(data).digest(), self.files[name][0]):
                raise PermissionError("交换文件内容已改变，请重新发布")
            return {"path": name, "data": b64(data), "size": len(data)}
        if op == "write":
            data = base64.b64decode(payload["data"], validate=True)
            self.upload(path, data)
            if managed:
                self.files[name] = (hashlib.sha256(data).digest(), len(data))
            return {"path": name, "size": len(data)}
        raise ValueError("未知文件操作")

    def terminal_command(self, channel, op, req):
        if op == "input":
            data = base64.b64decode(req["data"], validate=True)
            offset = 0
            while offset < len(data):
                chunk = data[offset:offset + BLOCK]
                n = ssh.channel_write_ex(channel, 0, chunk, len(chunk))
                if n <= 0:
                    raise OSError("终端输入没有送达")
                offset += n
            return {}
        if op == "resize":
            ok(ssh.channel_request_pty_size_ex(channel, req["cols"], req["rows"], 0, 0), "调整终端")
            return {}
        raise ValueError("当前人工通道不支持该请求")

    def command(self, req):
        op = req["op"]
        if self.device_shell:
            if op == "run.input" and req.get("action") == "drainOwner":
                return None  # No helper at handback.
            if op not in ("input", "resize"):
                raise ConnectionFailure("SSH_UNSUPPORTED", "网络设备终端不支持此操作")
        if self.shell and op in ("run.input", "input", "resize", "switch.begin", "switch.state", "switch.password", "terminal.pastePassword", "switch.identity", "switch.foreground", "switch.end"):
            if self.guard:
                return self.guard.command(req)
            if op in ("run.input", "switch.identity", "switch.foreground"):
                return None
            if op == "switch.state":
                return {"guarded": False, "canSend": False}
            if op in ("switch.password", "terminal.pastePassword"):
                raise ValueError("当前终端需要私密输入密码")
            if op == "switch.end":
                return {}
            return self.terminal_command(self.shell, "input" if op == "switch.begin" else op, req)
        if op == "files":
            return self.file_op(req["action"], req["payload"], req.get("exchange") is True)
        raise ValueError("当前通道不支持该请求")


def read_frame():
    raw = sys.stdin.buffer.readline(FRAME_LIMIT + 1)
    if not raw:
        return None
    if len(raw) > FRAME_LIMIT or raw[-1:] != b"\n":
        raise ValueError("请求帧过大")
    return json.loads(raw)


def main():
    first = read_frame()
    if first is None:
        return
    initialize()
    if first and first.get("op") == "probe":
        sock, session, key = handshake(first["address"], first["port"])
        try:
            result = describe_key(key)
        finally:
            disconnect(sock, session)
        emit(id=first["id"], result=result)
        return
    if first is None or first.get("op") != "connect":
        raise ValueError("缺少首次连接帧")
    try:
        remote = Remote(first.pop("target"), first.get("terminalType"))
    except HostKeyMismatch as exc:
        emit(id=first["id"], error=str(exc), code="HOST_KEY_MISMATCH", **exc.observation)
        return
    try:
        serve(remote, first)
    finally:
        if remote.shell:
            ssh.channel_free(remote.shell)
        if remote.sftp:
            ssh.sftp_shutdown(remote.sftp)
        disconnect(remote.sock, remote.session)


def serve(remote, first):
    if first.get("human"):
        try:
            remote.shell = remote.create_shell(first)
        except OSError:
            if not remote.device_shell:
                raise
            raise ConnectionFailure("SSH_PTY", "SSH 认证成功，但无法打开网络设备终端。请检查设备端登录会话数量和交互通道状态") from None
    emit(id=first["id"], result={"connected": True, "guarded": remote.guard is not None})
    requests = queue.Queue(64)
    def reader():
        try:
            while True:
                item = read_frame()
                requests.put(item)
                if item is None:
                    break
        except Exception:
            requests.put(None)

    threading.Thread(target=reader, daemon=True).start()
    while remote.pump():
        try:
            req = requests.get(timeout=0.02 if remote.shell else 0.2)
        except queue.Empty:
            continue
        if req is None:
            break
        try:
            emit(id=req["id"], result=remote.command(req))
        except (ValueError, OSError, KeyError, ssh.NativeLibraryError) as exc:
            emit(id=req["id"], error=str(exc), code=getattr(exc, "code", None))
            # A transport error cannot be retried transparently after dispatch.
            if ssh.session_last_errno(remote.session) in (-7, -13, -30, -43):
                break


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        emit(event="error", error=str(exc), code=getattr(exc, "code", None))
    finally:
        # A reader thread can still be waiting on stdin; no buffered-I/O finalizers.
        os._exit(0)
