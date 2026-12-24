"""Python binding for libhtk (ctypes, standard library only)."""

import ctypes as C
import json
import os
import sys


class HtkError(Exception):
    """`code` is a stable identifier such as "HTK_E_EXPIRED"."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Buffer(C.Structure):
    _fields_ = [("data", C.POINTER(C.c_ubyte)), ("len", C.c_size_t)]


class _Fingerprint(C.Structure):
    _fields_ = [(n, C.c_char_p) for n in ("board", "volume", "guid", "cpu")]


_BUF = C.POINTER(_Buffer)
_FP = C.POINTER(_Fingerprint)
_DATA = [C.c_char_p, C.c_size_t]
_SIGNATURES = {
    "htk_vault_new": [C.c_char_p, C.c_char_p, _FP, C.c_char_p, C.c_int64, C.POINTER(C.c_void_p)],
    "htk_vault_load": [C.c_char_p, C.c_char_p, _FP, *_DATA, C.POINTER(C.c_void_p)],
    "htk_vault_save": [C.c_void_p, _BUF],
    "htk_vault_status": [C.c_void_p, C.c_int64, _BUF],
    "htk_vault_import_licence": [C.c_void_p, *_DATA, C.c_int64],
    "htk_vault_import_renewal": [C.c_void_p, *_DATA, C.c_int64],
    "htk_vault_redeem_code": [C.c_void_p, C.c_char_p, C.c_int64, _BUF],
    "htk_vault_decrypt": [C.c_void_p, C.c_char_p, *_DATA, C.c_int64, _BUF],
    "htk_vault_encrypt": [
        C.c_void_p, C.c_char_p, C.c_char_p, C.c_char_p, *_DATA, C.c_int64, _BUF,
    ],
    "htk_inspect": [*_DATA, _BUF],
}


def _load():
    name = {"win32": "htk.dll", "darwin": "libhtk.dylib"}.get(sys.platform, "libhtk.so")
    here = os.path.dirname(os.path.abspath(__file__))
    lib = C.CDLL(os.environ.get("HTK_LIBRARY") or os.path.join(here, name))
    for fn, args in _SIGNATURES.items():
        getattr(lib, fn).argtypes = args
        getattr(lib, fn).restype = C.c_char_p
    lib.htk_buffer_free.argtypes = [_BUF]
    lib.htk_buffer_free.restype = None
    lib.htk_vault_free.argtypes = [C.c_void_p]
    lib.htk_vault_free.restype = None
    lib.htk_abi_version.restype = C.c_uint32
    if lib.htk_abi_version() != 1:
        raise ImportError("this binding needs libhtk ABI version 1")
    return lib


_lib = _load()


def _call(fn, *args):
    err = getattr(_lib, fn)(*args)
    if err:
        raise HtkError(err.decode())


def _call_bytes(fn, *args):
    buf = _Buffer()
    _call(fn, *args, C.byref(buf))
    try:
        return C.string_at(buf.data, buf.len)
    finally:
        _lib.htk_buffer_free(C.byref(buf))


def _identity(master, secret, fingerprint):
    if len(master) != 32 or len(secret) != 32:
        raise ValueError("keys must be 32 bytes")
    fp = _Fingerprint(*(s.encode() for s in fingerprint))
    return master, secret, C.byref(fp)


def inspect(data):
    """A file's header. Needs no key, so nothing in it is verified."""
    return json.loads(_call_bytes("htk_inspect", data, len(data)))


class Vault:
    """One lab PC. Store `save()` after every call that changes the vault.

    `fingerprint` is (board serial, volume serial, machine GUID, CPU ID);
    `now` is always Unix seconds.
    """

    def __init__(self, master, secret, fingerprint, *, pc_id=None, now=0, state=None):
        self._h = C.c_void_p()
        ids = _identity(master, secret, fingerprint)
        if state is not None:
            _call("htk_vault_load", *ids, state, len(state), C.byref(self._h))
        elif pc_id is not None:
            _call("htk_vault_new", *ids, pc_id.encode(), now, C.byref(self._h))
        else:
            raise ValueError("give pc_id or state")

    def close(self):
        if self._h:
            _lib.htk_vault_free(self._h)
            self._h = C.c_void_p()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __del__(self):
        if getattr(self, "_h", None) and _lib:
            self.close()

    def save(self):
        return _call_bytes("htk_vault_save", self._h)

    def status(self, now):
        return json.loads(_call_bytes("htk_vault_status", self._h, now))

    def import_licence(self, data, now):
        _call("htk_vault_import_licence", self._h, data, len(data), now)

    def import_renewal(self, data, now):
        _call("htk_vault_import_renewal", self._h, data, len(data), now)

    def redeem_code(self, code, now):
        return json.loads(_call_bytes("htk_vault_redeem_code", self._h, code.encode(), now))

    def decrypt(self, program, data, now):
        return _call_bytes("htk_vault_decrypt", self._h, program.encode(), data, len(data), now)

    def encrypt(self, program, name, data, now, mime=""):
        return _call_bytes(
            "htk_vault_encrypt", self._h, program.encode(), name.encode(), mime.encode(),
            data, len(data), now,
        )
