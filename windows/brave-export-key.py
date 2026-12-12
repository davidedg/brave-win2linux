#!/usr/bin/env python3
# Extracts from Windows the keys Brave uses to encrypt cookies, sessions and passwords,
# so that the Linux migrator (brave-win2linux) can decrypt them again and re-encrypt
# them into Brave Origin's format. See
# windows/README.md.
#
# Produces two hex files in the current folder (or at the given paths):
#   brave_appbound_key.hex  App-Bound key ("v20" secrets): decrypted by Brave's elevation
#                           service (IElevator COM). For the elevator's path validation the
#                           process must run INSIDE Brave's install folder: brave-export-key.ps1
#                           handles that, copying python.exe there and running this script.
#   brave_dpapi_key.hex     DPAPI key ("v10" secrets, usually old cookies/passwords):
#                           decrypted with CryptUnprotectData in the user's context.
#                           Best-effort: if it fails, migration still works as long as the
#                           secrets are v20 (the current case).
#
# Uses only ctypes + comtypes: it does NOT import "cryptography" (its native module does
# not load from Brave's folder). The actual decryption happens on Linux.
#
# Usage: py brave-export-key.py [appbound_file.hex] [dpapi_file.hex]
import os, sys, json, base64, ctypes
from ctypes import POINTER, c_void_p, c_ulong, c_wchar_p, c_char_p, windll, string_at, byref
from ctypes import wintypes

LOCAL_STATE = os.path.expandvars(
    r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Local State")

# --- App-Bound key (v20): Brave's elevation service via COM ---
# CLSID = AppID of the BraveElevationService; IID of the classic IElevator interface.
# Taken from the real registry (HKLM\SOFTWARE\Classes\AppID and ...\Interface) on Brave 158.
CLSCTX_LOCAL_SERVER = 4

def extract_appbound(blob):
    import comtypes
    from comtypes import GUID, COMMETHOD, HRESULT, IUnknown, CoCreateInstance

    class IElevator(IUnknown):
        _iid_ = GUID("{F396861E-0C8E-4C71-8256-2FAE6D759CE9}")
        _methods_ = [
            COMMETHOD([], HRESULT, "RunRecoveryCRXElevated",
                (['in'], c_wchar_p, "crx_path"), (['in'], c_wchar_p, "browser_appid"),
                (['in'], c_wchar_p, "browser_version"), (['in'], c_wchar_p, "session_id"),
                (['in'], wintypes.DWORD, "caller_proc_id"), (['out'], POINTER(c_void_p), "proc_handle")),
            COMMETHOD([], HRESULT, "EncryptData",
                (['in'], wintypes.DWORD, "protection_level"), (['in'], c_void_p, "plaintext"),
                (['out'], POINTER(c_void_p), "ciphertext"), (['out'], POINTER(wintypes.DWORD), "last_error")),
            COMMETHOD([], HRESULT, "DecryptData",
                (['in'], c_void_p, "ciphertext"),
                (['out'], POINTER(c_void_p), "plaintext"), (['out'], POINTER(wintypes.DWORD), "last_error")),
        ]

    oleaut32 = windll.oleaut32
    oleaut32.SysAllocStringByteLen.restype = c_void_p
    oleaut32.SysAllocStringByteLen.argtypes = [c_char_p, c_ulong]
    oleaut32.SysStringByteLen.restype = c_ulong
    oleaut32.SysStringByteLen.argtypes = [c_void_p]

    comtypes.CoInitializeEx()
    elev = CoCreateInstance(GUID("{576B31AF-6369-4B6B-8560-E4B203A97A8B}"),
                            interface=IElevator, clsctx=CLSCTX_LOCAL_SERVER)
    # IMPERSONATE: the elevator refuses decryption without impersonation of the caller.
    windll.ole32.CoSetProxyBlanket(elev, 0xFFFFFFFF, 0, None, 6, 3, None, 0x40)
    ptr, last_error = elev.DecryptData(oleaut32.SysAllocStringByteLen(blob, len(blob)))
    key = string_at(ptr, oleaut32.SysStringByteLen(ptr))
    if len(key) < 32:
        raise SystemExit("App-Bound key of %d bytes (last_error=%s): path validation "
                         "failed? Run it via brave-export-key.ps1." % (len(key), last_error))
    return key[-32:]  # some builds prepend a flag byte

# --- DPAPI key (v10): CryptUnprotectData in the user's context ---
class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", POINTER(ctypes.c_char))]

def dpapi_unprotect(data):
    bin_ = _BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)),
                                        POINTER(ctypes.c_char)))
    out = _BLOB()
    if not windll.crypt32.CryptUnprotectData(byref(bin_), None, None, None, None, 0, byref(out)):
        raise ctypes.WinError()
    res = string_at(out.pbData, out.cbData)
    windll.kernel32.LocalFree(out.pbData)
    return res

def main():
    out_ab = sys.argv[1] if len(sys.argv) > 1 else "brave_appbound_key.hex"
    out_dp = sys.argv[2] if len(sys.argv) > 2 else "brave_dpapi_key.hex"
    osc = json.load(open(LOCAL_STATE, encoding="utf-8"))["os_crypt"]

    blob = base64.b64decode(osc["app_bound_encrypted_key"])
    if blob[:4] != b"APPB":
        raise SystemExit("app_bound_encrypted_key does not start with APPB: %r" % blob[:4])
    key = extract_appbound(blob[4:])
    os.makedirs(os.path.dirname(os.path.abspath(out_ab)), exist_ok=True)
    with open(out_ab, "w") as f:
        f.write(key.hex())
    print("[OK] App-Bound key (v20, 32 bytes) ->", os.path.abspath(out_ab))

    enc = osc.get("encrypted_key")
    if enc:
        try:
            raw = base64.b64decode(enc)
            if raw[:5] != b"DPAPI":
                raise ValueError("encrypted_key does not start with DPAPI")
            dk = dpapi_unprotect(raw[5:])
            if len(dk) != 32:
                raise ValueError("DPAPI key of %d bytes" % len(dk))
            os.makedirs(os.path.dirname(os.path.abspath(out_dp)), exist_ok=True)
            with open(out_dp, "w") as f:
                f.write(dk.hex())
            print("[OK] DPAPI key (v10, 32 bytes) ->", os.path.abspath(out_dp))
        except Exception as e:
            print("[..] DPAPI key not extracted (%s): fine if you have no v10 secrets." % e)

if __name__ == "__main__":
    main()
