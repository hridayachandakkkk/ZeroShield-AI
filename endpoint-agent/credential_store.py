import ctypes
from ctypes import wintypes
import json


class Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def protect(data: str) -> bytes:
    raw = data.encode("utf-8")
    source_buffer = ctypes.create_string_buffer(raw, len(raw))
    source_pointer = ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_byte))
    protected = Blob()
    crypt_protect = ctypes.windll.crypt32.CryptProtectData
    crypt_protect.argtypes = [
        ctypes.POINTER(Blob), ctypes.c_wchar_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob),
    ]
    crypt_protect.restype = wintypes.BOOL
    if not ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(Blob(len(raw), source_pointer)),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(protected),
    ):
        raise OSError("Windows DPAPI protection failed")
    result = ctypes.string_at(protected.pbData, protected.cbData)
    ctypes.windll.kernel32.LocalFree(protected.pbData)
    return result


def unprotect(raw: bytes) -> str:
    source = (ctypes.c_byte * len(raw)).from_buffer_copy(raw)
    protected = Blob(len(raw), source)
    output = Blob()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(protected),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(output),
    ):
        raise OSError("Windows DPAPI deprotection failed")
    result = ctypes.string_at(output.pbData, output.cbData).decode("utf-8")
    ctypes.windll.kernel32.LocalFree(output.pbData)
    return result
