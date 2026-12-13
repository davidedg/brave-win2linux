"""App-Bound key derivation from a mounted, powered-off Windows disk (path B).

Alternative to the key file exported on Windows (path A, winkey.py): read the
Windows registry hives and DPAPI masterkeys straight from the mounted NTFS
partition and derive the same 32-byte App-Bound (v20) key -- plus the v10 DPAPI
key when present -- without booting Windows. The user types their Windows login
password; it unlocks the user DPAPI masterkeys and is never saved.

Both providers hand the wizard the same 32-byte key, so from there on the
re-encryption (convert.py) is identical; the key is always confirmed by a trial
decryption (convert.verify_keys) before the destination is touched.

The DPAPI / App-Bound chain is adapted from rviach/chrome-offline-to-brave
(MIT), audited and validated against a known-good key on real data. Two payload
shapes are handled after the two DPAPI layers:
  - Brave "direct key": the 32-byte key is in clear (validated here);
  - Chrome 137+ KSP flag-0x03 wrap: unwrapped via the SystemKeys container.
The AES-GCM tag in the flag-0x03 payload self-verifies, so that branch either
returns the correct key or fails -- a wrong key cannot slip through.

This module reads only; it never writes to the Windows partition. It raises
MigrateError on any failure. impacket + pycryptodomex (Fedora: python3-impacket,
python3-pycryptodomex) are imported lazily, so path A works without them.
"""

import base64
import contextlib
import importlib.util
import io
import json
import os
import shutil
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .errors import MigrateError
from .logutil import info

# Public constants for the Chrome 137+ KSP (flag 0x03) branch; provenance:
# SpecterOps 2025 / aabston 2026, as used by rviach/chrome-offline-to-brave.
_KSP_ENTROPY = b"xT5rZW5qVVbrvpuA\x00"
_XOR_KEY = bytes.fromhex(
    "CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390")
_DPAPI_BLOB_MAGIC = b"\x01\x00\x00\x00\xd0\x8c\x9d\xdf"
_PRIVKEYBLOB_MAGIC = b"\x07\x02\x00\x00\x00\xa4\x00\x00"  # PRIVATEKEYBLOB, CALG_RSA_KEYX


@dataclass
class OfflineInputs:
    """Everything needed to derive the key offline, located on the mount."""
    win_root: Path          # Windows partition root (holds Windows/, Users/, ...)
    system_hive: Path       # Windows/System32/config/SYSTEM
    security_hive: Path     # Windows/System32/config/SECURITY
    sys_protect: Path       # Windows/System32/Microsoft/Protect/S-1-5-18/User
    user_protect: Path      # Users/<user>/AppData/Roaming/Microsoft/Protect/<SID>
    sid: str                # the Windows user's SID
    ksp_dir: Path           # ProgramData/Microsoft/Crypto/SystemKeys (may be absent)
    local_state: Path       # <User Data>/Local State (holds app_bound_encrypted_key)
    user: str               # Windows username (shown in the password prompt)


def locate_offline_inputs(user_data):
    """Locate the offline inputs starting from a Brave 'User Data' path.

    Returns an OfflineInputs if this sits on a real Windows partition (hives and
    DPAPI Protect dirs present), otherwise None -- e.g. a manual local copy,
    where only path A (the exported key file) is possible.
    """
    try:
        user_data = Path(user_data)
        # Windows root = nearest ancestor holding the SYSTEM hive.
        win_root = None
        for anc in [user_data, *user_data.parents]:
            if (anc / "Windows/System32/config/SYSTEM").is_file():
                win_root = anc
                break
        if win_root is None:
            return None

        # User home = the ancestor just above 'AppData' on the path.
        user_home = None
        for anc in user_data.parents:
            if anc.name == "AppData":
                user_home = anc.parent
                break
        if user_home is None:
            return None

        security_hive = win_root / "Windows/System32/config/SECURITY"
        sys_protect = win_root / "Windows/System32/Microsoft/Protect/S-1-5-18/User"
        protect_root = user_home / "AppData/Roaming/Microsoft/Protect"
        sid_dir = _first_user_sid_dir(protect_root)
        if sid_dir is None or not security_hive.is_file() or not sys_protect.is_dir():
            return None

        return OfflineInputs(
            win_root=win_root,
            system_hive=win_root / "Windows/System32/config/SYSTEM",
            security_hive=security_hive,
            sys_protect=sys_protect,
            user_protect=sid_dir,
            sid=sid_dir.name,
            ksp_dir=win_root / "ProgramData/Microsoft/Crypto/SystemKeys",
            local_state=user_data / "Local State",
            user=user_home.name,
        )
    except OSError:
        return None


def _first_user_sid_dir(protect_root):
    try:
        cands = sorted(p for p in protect_root.iterdir()
                       if p.is_dir() and p.name.startswith("S-1-5-21-"))
    except OSError:
        return None
    return cands[0] if cands else None


# --------------------------------------------------------------------------
# Lazy dependency load
# --------------------------------------------------------------------------
class _Deps:
    def __init__(self):
        try:
            from impacket import LOG
            from impacket.dpapi import (MasterKeyFile, MasterKey, deriveKeysFromUser,
                                        DPAPI_BLOB, bin_to_string)
            from impacket.examples.secretsdump import LocalOperations, LSASecrets
        except ImportError as e:
            raise MigrateError(
                "Extracting the key from the disk needs extra packages: "
                "sudo dnf install python3-impacket python3-pycryptodomex (%s)" % e)
        LOG.setLevel("ERROR")
        self.MasterKeyFile = MasterKeyFile
        self.MasterKey = MasterKey
        self.deriveKeysFromUser = deriveKeysFromUser
        self.DPAPI_BLOB = DPAPI_BLOB
        self.bin_to_string = bin_to_string
        self.LocalOperations = LocalOperations
        self.LSASecrets = LSASecrets


def offline_deps_available():
    """True when the packages path B needs (impacket + pycryptodomex) can be
    imported, checked without importing them. Lets the UI warn before asking for
    the Windows password, instead of only after _Deps() fails."""
    return all(importlib.util.find_spec(m) is not None
               for m in ("impacket", "Cryptodome"))


def _disable_core_dumps():
    """Best-effort: mark this process non-dumpable (prctl PR_SET_DUMPABLE 0), so
    a crash cannot write a core file with key material to disk and another
    process cannot ptrace it to read the Windows password. Needs no privilege;
    failure (e.g. non-Linux) is ignored."""
    try:
        import ctypes
        PR_SET_DUMPABLE = 4
        ctypes.CDLL(None, use_errno=True).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        pass


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------
def derive_keys_offline(inp, password, want_dpapi=True):
    """Derive (appbound32, dpapi32|None) from the mounted disk + Windows password.

    Raises MigrateError on any failure (missing deps, wrong password, missing
    masterkey, unsupported payload). The keys stay in memory; nothing is written.
    """
    _disable_core_dumps()
    D = _Deps()
    info("Reading the Windows registry hives (read only)...")
    sys_keys = _system_masterkeys(inp, D)
    info("Unlocking the user keys with the Windows password...")
    user_keys = _user_masterkeys(inp, password, D)
    if not user_keys:
        # We only reach here with the user masterkeys present but none
        # decryptable by (SID, typed password). That single outcome has
        # several possible causes and we cannot tell which one applies, so
        # we list them rather than assert "wrong password".
        raise MigrateError(
            "Could not unlock the Windows user keys with that password.\n"
            "\n"
            "This can mean any of:\n"
            "- the password is wrong, or was changed and not yet used to sign "
            "in on this PC;\n"
            "- the password was reset by an administrator (older keys then "
            "become unrecoverable);\n"
            "- this PC signs in without a typed password -- an emailed code, a "
            "PIN or Windows Hello -- so no password can unlock the keys from "
            "the disk at all.\n"
            "\n"
            "The tool cannot tell which of these it is. If you sign in to "
            "Windows without typing a password, use the key file (.hex) "
            "exported on Windows instead: that method does not require it.")

    info("Deriving the App-Bound key...")
    appbound = _recover_appbound(inp, sys_keys, user_keys, D)

    dpapi = None
    if want_dpapi:
        dpapi = _recover_v10(inp, user_keys, D)
    return appbound, dpapi


# --------------------------------------------------------------------------
# DPAPI masterkeys
# --------------------------------------------------------------------------
def _ramdir():
    """A writable tmpfs directory for the throwaway hive copies, or None to let
    tempfile choose (usually /tmp, itself tmpfs on Fedora). Prefers the per-user
    runtime dir, then /dev/shm; both are tmpfs on Linux, so the copies stay in
    RAM rather than on the SSD."""
    for base in (os.environ.get("XDG_RUNTIME_DIR"), "/dev/shm"):
        if base and os.path.isdir(base) and os.access(base, os.W_OK):
            return base
    return None


def _system_masterkeys(inp, D):
    """SYSTEM-context (S-1-5-18) masterkeys, decrypted without any password via
    the DPAPI machine/user keys stored in the SECURITY hive."""
    found = {}

    def cb(secret_type, secret):
        if isinstance(secret, str) and secret.startswith("dpapi_machinekey:"):
            for line in secret.split("\n"):
                kind, _, hexpart = line.partition(":")
                kind = kind.strip()
                if kind in ("dpapi_machinekey", "dpapi_userkey"):
                    name = "machine" if kind.endswith("machinekey") else "user"
                    found[name] = bytes.fromhex(hexpart.strip().removeprefix("0x"))

    # impacket's registry parser opens the hive 'r+b' (it may replay the
    # transaction log), which fails on the read-only Windows mount. We only
    # read, so work on private writable copies and delete them afterwards.
    # secretsdump also prints secrets to stdout by default: silence it so no
    # key material ever reaches the terminal or the journal.
    # mkdtemp makes the dir 0700; _ramdir keeps the copies on tmpfs (RAM).
    # copyfile takes the contents only (not the NTFS mount's permissive mode),
    # and we force 0600 so the copies are owner-only whatever the umask.
    tmpd = tempfile.mkdtemp(prefix="bm-hives-", dir=_ramdir())
    try:
        sys_copy = os.path.join(tmpd, "SYSTEM")
        sec_copy = os.path.join(tmpd, "SECURITY")
        for src, dst in ((inp.system_hive, sys_copy), (inp.security_hive, sec_copy)):
            shutil.copyfile(str(src), dst)
            os.chmod(dst, 0o600)
        with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn), \
                contextlib.redirect_stderr(dn):
            boot_key = D.LocalOperations(sys_copy).getBootKey()
            lsa = D.LSASecrets(sec_copy, boot_key, None, isRemote=False,
                               history=False, perSecretCallback=cb)
            lsa.dumpSecrets()
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)

    if "machine" not in found or "user" not in found:
        raise MigrateError("Could not read the DPAPI system keys from the "
                           "SYSTEM/SECURITY hives.")
    candidates = [found["user"], found["machine"]]
    keys = _decrypt_masterkey_dir(inp.sys_protect, candidates, D)
    if not keys:
        raise MigrateError("Could not decrypt any SYSTEM masterkey.")
    return keys


def _user_masterkeys(inp, password, D):
    """User-context masterkeys: need the Windows login password. Tries every SID
    folder under Protect (normally one), so a profile with several accounts in
    the same Roaming is handled; only the matching user's keys decrypt."""
    keys = {}
    protect_root = inp.user_protect.parent
    try:
        sid_dirs = sorted(p for p in protect_root.iterdir()
                          if p.is_dir() and p.name.startswith("S-1-5-21-"))
    except OSError:
        sid_dirs = [inp.user_protect]
    for sid_dir in sid_dirs:
        candidates = D.deriveKeysFromUser(sid_dir.name, password)
        keys.update(_decrypt_masterkey_dir(sid_dir, candidates, D))
    return keys


def _decrypt_masterkey_dir(prot_dir, candidates, D):
    """Decrypt every masterkey file in <prot_dir> with the candidate keys.
    Returns {guid: masterkey-bytes}."""
    out = {}
    try:
        paths = sorted(Path(prot_dir).glob("*"))
    except OSError:
        return out
    for path in paths:
        if path.is_dir():
            continue
        try:
            data = path.read_bytes()
            mkf = D.MasterKeyFile(data)
            guid = mkf["Guid"].decode("utf-16le")
            rest = data[len(mkf):]
            segments = []
            if mkf["MasterKeyLen"] > 0:
                segments.append(D.MasterKey(rest[:mkf["MasterKeyLen"]]))
                rest = rest[mkf["MasterKeyLen"]:]
            if mkf["BackupKeyLen"] > 0:
                segments.append(D.MasterKey(rest[:mkf["BackupKeyLen"]]))
        except Exception:
            continue
        for seg in segments:
            matched = False
            for cand in candidates:
                try:
                    key = seg.decrypt(cand)
                except Exception:
                    key = None
                if key:
                    out.setdefault(guid, key)
                    matched = True
                    break
            if matched:
                break
    return out


def _dpapi_decrypt(blob_bytes, keys_by_guid, D, entropy=None):
    """Decrypt one DPAPI blob with a {masterkey-guid: bytes} map, or None."""
    blob = D.DPAPI_BLOB(blob_bytes)
    guid = D.bin_to_string(blob["GuidMasterKey"]).lower()
    key = keys_by_guid.get(guid)
    if key is None:
        return None
    try:
        return blob.decrypt(key, entropy)
    except Exception:
        return None


# --------------------------------------------------------------------------
# App-Bound (v20) and DPAPI (v10) key chains
# --------------------------------------------------------------------------
def _read_local_state(inp):
    try:
        return json.loads(Path(inp.local_state).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise MigrateError("Cannot read Local State (%s)." % e)


def _recover_appbound(inp, sys_keys, user_keys, D):
    ls = _read_local_state(inp)
    b64 = ls.get("os_crypt", {}).get("app_bound_encrypted_key")
    if not b64:
        raise MigrateError("Local State has no app_bound_encrypted_key "
                           "(is this a Brave v20 profile?).")
    blob = base64.b64decode(b64)
    if blob[:4] != b"APPB":
        raise MigrateError("Unexpected app-bound key prefix.")

    outer = _dpapi_decrypt(blob[4:], sys_keys, D)          # SYSTEM layer
    if outer is None:
        raise MigrateError("Outer (SYSTEM) DPAPI layer failed.")
    inner = _dpapi_decrypt(outer, user_keys, D)            # user layer
    if inner is None:
        raise MigrateError("Inner (user) DPAPI layer failed: wrong Windows password?")

    st = io.BytesIO(inner)
    vlen1 = struct.unpack("<I", st.read(4))[0]
    st.read(vlen1)                                         # validation (install path)
    vlen2 = struct.unpack("<I", st.read(4))[0]
    field2 = st.read(vlen2)
    if vlen2 == 32:
        return field2                                     # Brave: key in clear
    return _recover_ksp(field2, sys_keys, inp.ksp_dir, D)  # Chrome 137+ flag 0x03


def _recover_v10(inp, user_keys, D):
    """Best-effort v10 (DPAPI) key from os_crypt.encrypted_key: same user
    masterkeys already decrypted. Returns 32 bytes or None."""
    ls = _read_local_state(inp)
    b64 = ls.get("os_crypt", {}).get("encrypted_key")
    if not b64:
        return None
    blob = base64.b64decode(b64)
    if blob[:5] != b"DPAPI":
        return None
    key = _dpapi_decrypt(blob[5:], user_keys, D)
    return key if (key and len(key) == 32) else None


# --------------------------------------------------------------------------
# Chrome 137+ KSP flag-0x03 unwrap (kept for newer Chrome/Brave sources).
# Adapted from rviach/chrome-offline-to-brave (MIT). The GCM tag self-verifies.
# --------------------------------------------------------------------------
def _recover_ksp(payload, sys_keys, ksp_dir, D):
    try:
        from Cryptodome.Cipher import AES, PKCS1_v1_5
        from impacket.dpapi import privatekeyblob_to_pkcs1
    except ImportError as e:
        raise MigrateError("Extracting this key needs python3-pycryptodomex (%s)." % e)

    flag = payload[0]
    if flag != 3:
        raise MigrateError("Unsupported App-Bound payload (flag 0x%02x): only the "
                           "Brave direct key and Chrome 137+ (flag 0x03) are handled." % flag)
    enc_key, iv, ct_tag = payload[1:33], payload[33:45], payload[45:93]
    containers = list(_scan_ksp_containers(ksp_dir, sys_keys, D))
    if not containers:
        raise MigrateError("No usable SystemKeys (KSP) container found to unwrap the key.")

    def gcm_try(key):
        try:
            return AES.new(key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(
                ct_tag[:-16], ct_tag[-16:])
        except ValueError:
            return None

    candidates = []
    # Strategy 1: offline RSA unwrap from the container's PRIVATEKEYBLOB.
    for _path, blob in containers:
        i = blob.find(_PRIVKEYBLOB_MAGIC)
        bb = blob
        if i < 0 and blob[:4] == b"RSA2":
            bb = bytes((0x07, 0x02, 0x00, 0x00)) + struct.pack("<I", 0x0000A400) + blob
            i = 0
        if i < 0:
            continue
        try:
            rsa_key = privatekeyblob_to_pkcs1(_parse_privkeyblob(bb[i:]))
            dec = PKCS1_v1_5.new(rsa_key).decrypt(enc_key, b"\x00" * 32)
            if len(dec) == 32:
                candidates.append(bytes(a ^ b for a, b in zip(dec, _XOR_KEY)))
        except Exception:
            continue
    # Strategy 2/3: the DPAPI/KDBM result is the wrapping material (empirical).
    for _path, blob in containers:
        if len(blob) >= 32:
            k32 = blob[:32]
            candidates.append(bytes(a ^ b for a, b in zip(k32, _XOR_KEY)))
            if len(enc_key) % 16 == 0:
                dec = AES.new(k32, AES.MODE_CBC, iv=b"\x00" * 16).decrypt(enc_key)[:32]
                candidates.append(bytes(a ^ b for a, b in zip(dec, _XOR_KEY)))
        if blob[:4] == b"KDBM" and len(blob) >= 44:
            cb = int.from_bytes(blob[8:12], "little")
            ksp_key = blob[12:12 + cb]
            candidates.append(bytes(a ^ b for a, b in zip(ksp_key, _XOR_KEY)))
            if len(enc_key) % 16 == 0:
                dec = AES.new(ksp_key, AES.MODE_CBC, iv=b"\x00" * 16).decrypt(enc_key)[:32]
                candidates.append(bytes(a ^ b for a, b in zip(dec, _XOR_KEY)))

    for key in candidates:
        plain = gcm_try(key)
        if plain is not None and len(plain) == 32:
            return plain
    raise MigrateError("Could not unwrap the App-Bound key from the KSP container.")


def _scan_ksp_containers(ksp_dir, sys_keys, D):
    """Yield (path, decrypted-payload) for every DPAPI blob inside the
    Microsoft Software KSP system-key files that opens with the SYSTEM
    masterkeys (+ the elevation-service entropy)."""
    try:
        names = sorted(os.listdir(ksp_dir))
    except OSError:
        return
    for name in names:
        path = os.path.join(ksp_dir, name)
        try:
            data = open(path, "rb").read()
        except OSError:
            continue
        seen = set()
        off = 0
        while True:
            off = data.find(_DPAPI_BLOB_MAGIC, off)
            if off < 0:
                break
            for ent in (_KSP_ENTROPY, None):
                plain = _dpapi_decrypt(data[off:], sys_keys, D, ent)
                if plain is not None:
                    seen.add(off)
                    yield path, plain
                    break
            off += 1
        off = 0
        while True:
            off = data.find(bytes.fromhex("d08c9ddf"), off)
            if off < 0:
                break
            start = off - 20
            if start < 0 or len(data) - start < 128:
                off += 1
                continue
            if start not in seen:
                for ent in (_KSP_ENTROPY, None):
                    try:
                        plain = _dpapi_decrypt(data[start:], sys_keys, D, ent)
                    except Exception:
                        plain = None
                    if plain is not None:
                        seen.add(start)
                        yield path, plain
                        break
            off += 1


def _parse_privkeyblob(data):
    """Minimal MS PRIVATEKEYBLOB (CALG_RSA_KEYX) parser."""
    bitlen = struct.unpack_from("<I", data, 12)[0]
    pubexp = struct.unpack_from("<I", data, 16)[0]
    nbytes = bitlen // 8
    o = 20
    modulus = data[o:o + nbytes][::-1]; o += nbytes
    prime1 = data[o:o + nbytes // 2][::-1]; o += nbytes // 2
    prime2 = data[o:o + nbytes // 2][::-1]; o += nbytes // 2
    exp1 = data[o:o + nbytes // 2][::-1]; o += nbytes // 2
    exp2 = data[o:o + nbytes // 2][::-1]; o += nbytes // 2
    coeff = data[o:o + nbytes // 2][::-1]; o += nbytes // 2
    privexp = data[o:o + nbytes][::-1]
    return {"publickeystruc": data[:8], "rsapubkey": {"pubexp": pubexp},
            "modulus": modulus, "prime1": prime1, "prime2": prime2,
            "exponent1": exp1, "exponent2": exp2,
            "coefficient": coeff, "privateExponent": privexp}
