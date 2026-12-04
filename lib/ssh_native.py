"""Minimal ctypes declarations for the public libssh2 1.x ABI used by ssh_worker."""
import ctypes as c
import os
import sys
from ctypes.util import find_library

class NativeLibraryError(RuntimeError):
    code = "SSH_NATIVE_LIBRARY"


def load_library():
    override = os.environ.get("DSH_LIBSSH2_PATH")
    if override:
        if not os.path.isabs(override):
            raise NativeLibraryError("宿主的 DSH_LIBSSH2_PATH 必须指向 libssh2 动态库的绝对路径")
        candidates = [override]
    else:
        # ldconfig or compiler utilities can be absent even when the runtime loader has the SONAME.
        try:
            discovered = find_library("ssh2")
        except OSError:
            discovered = None
        names = (["libssh2.dll", "libssh2-1.dll"] if os.name == "nt" else
                 ["libssh2.1.dylib", "libssh2.dylib"] if sys.platform == "darwin" else
                 ["libssh2.so.1", "libssh2.so"])
        candidates = [discovered, *names]
    for path in dict.fromkeys(candidates):
        if path:
            try:
                return c.CDLL(path)
            except OSError:
                continue
    if override:
        raise NativeLibraryError("宿主无法加载 DSH_LIBSSH2_PATH 指定的动态库，请检查文件、架构及其依赖")
    raise NativeLibraryError("宿主无法加载 libssh2。请安装与 Python 架构匹配的 libssh2 运行库，或通过 DSH_LIBSSH2_PATH 指定其绝对路径")


lib = load_library()
P, I, UI, L, UL, SZ, SS, B = c.c_void_p, c.c_int, c.c_uint, c.c_long, c.c_ulong, c.c_size_t, c.c_ssize_t, c.c_char_p


class Attributes(c.Structure):
    _fields_ = [("flags", UL), ("size", c.c_uint64), ("uid", UL), ("gid", UL),
                ("mode", UL), ("atime", UL), ("mtime", UL)]


# Bind each operation on demand. Reading a fingerprint needs no SFTP or user-auth symbols.
signatures = {}


def declare(name, result, *arguments):
    signatures[name] = (result, arguments)


def __getattr__(name):
    if name not in signatures:
        raise AttributeError(name)
    result, arguments = signatures[name]
    try:
        function = getattr(lib, "libssh2_" + name)
    except AttributeError:
        raise NativeLibraryError("宿主 libssh2 缺少接口 libssh2_" + name + "，请更新或更换运行库") from None
    function.argtypes = arguments
    function.restype = result
    globals()[name] = function
    return function


declare("init", I, I)
declare("session_init_ex", P, P, P, P, P)
declare("session_set_blocking", None, P, I)
declare("session_set_timeout", None, P, L)
declare("session_handshake", I, P, SZ if os.name == "nt" else I)
declare("session_hostkey", P, P, c.POINTER(SZ), c.POINTER(I))
declare("session_last_errno", I, P)
declare("userauth_password_ex", I, P, B, UI, B, UI, P)
declare("userauth_publickey_frommemory", I, P, B, SZ, B, SZ, B, SZ, B)
declare("channel_open_ex", P, P, B, UI, UI, UI, B, UI)
declare("channel_request_pty_ex", I, P, B, UI, P, UI, I, I, I, I)
declare("channel_request_pty_size_ex", I, P, I, I, I, I)
declare("channel_process_startup", I, P, B, UI, B, UI)
declare("channel_read_ex", SS, P, I, P, SZ)
declare("channel_write_ex", SS, P, I, B, SZ)
declare("channel_eof", I, P)
declare("channel_close", I, P)
declare("channel_get_exit_status", I, P)
declare("channel_free", I, P)
declare("keepalive_config", None, P, I, UI)
declare("keepalive_send", I, P, c.POINTER(I))
declare("session_disconnect_ex", I, P, I, B, B)
declare("session_free", I, P)
declare("sftp_init", P, P)
declare("sftp_shutdown", I, P)
declare("sftp_last_error", UL, P)
declare("sftp_symlink_ex", I, P, B, UI, P, UI, I)
declare("sftp_stat_ex", I, P, B, UI, I, c.POINTER(Attributes))
declare("sftp_open_ex", P, P, B, UI, UL, L, I)
declare("sftp_readdir_ex", I, P, P, SZ, P, SZ, c.POINTER(Attributes))
declare("sftp_close_handle", I, P)
declare("sftp_read", SS, P, P, SZ)
declare("sftp_write", SS, P, B, SZ)
declare("sftp_unlink_ex", I, P, B, UI)
declare("sftp_mkdir_ex", I, P, B, UI, L)
declare("sftp_rename_ex", I, P, B, UI, B, UI, L)
