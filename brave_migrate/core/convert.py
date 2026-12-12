"""Heart of the migration: re-encrypting the secrets and safe orchestration.

Windows' encrypted state is App-Bound (v20, AES-256-GCM) or DPAPI (v10): it is
decrypted with the keys extracted on Windows and re-encrypted into Brave Origin's
format (v11, AES-128-CBC with the keyring key). The cookie path
(Default/Network/Cookies) and the clean-replace copy are choices verified on real
data: see the comments in consolidate_cookies and migrate_profile.
"""

import os
import shutil
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import fsutil, profiles
from .errors import MigrateError
from .keyring_v11 import V11_IV
from .logutil import info, warn

# Cache folders NOT to copy (they are regenerated; they would only bloat the copy).
SKIP_DIRS = {
    "Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache",
    "GraphiteDawnCache", "GrShaderCache", "ShaderCache", "CacheStorage", "ScriptCache",
    "component_crx_cache", "extensions_crx_cache", "Crashpad", "Crash Reports",
}
# Cookie DB files (SQLite DB + sidecars): not copied by copytree; consolidate_cookies()
# places them at the path Brave Origin actually reads.
COOKIE_FILES = {"Cookies", "Cookies-journal", "Cookies-wal"}


class Reencryptor:
    def __init__(self, v11key, appbound, dpapi):
        self.v11key, self.appbound, self.dpapi = v11key, appbound, dpapi
        self.n_v20 = self.n_v10 = self.n_fail = 0

    def to_plain(self, blob):
        ver = blob[:3]
        if ver == b"v20":
            if not self.appbound:
                raise MigrateError("Found v20 secrets but the App-Bound key is missing (BRAVE_KEY).")
            self.n_v20 += 1
            return AESGCM(self.appbound).decrypt(blob[3:15], blob[15:], None)
        if ver == b"v10":
            if not self.dpapi:
                raise MigrateError("Found v10 secrets but the DPAPI key is missing (BRAVE_DPAPI_KEY).")
            self.n_v10 += 1
            return AESGCM(self.dpapi).decrypt(blob[3:15], blob[15:], None)
        raise ValueError("not a Windows version: %r" % ver)

    def to_v11(self, plaintext):
        padlen = 16 - (len(plaintext) % 16)
        padded = plaintext + bytes([padlen]) * padlen
        enc = Cipher(algorithms.AES(self.v11key), modes.CBC(V11_IV)).encryptor()
        return b"v11" + enc.update(padded) + enc.finalize()

    def convert_column(self, db_path, table, column):
        """Re-encrypt in place the encrypted column of a table, if DB and table exist."""
        db_path = Path(db_path)
        if not db_path.exists():
            return
        con = sqlite3.connect(db_path)
        try:
            cur = con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,))
            if not cur.fetchone():
                return
            rows = con.execute("SELECT rowid, %s FROM %s" % (column, table)).fetchall()
            done = 0
            for rowid, val in rows:
                if val is None:
                    continue
                blob = bytes(val)
                if blob[:3] not in (b"v20", b"v10"):
                    continue  # empty, already v11, or not encrypted: leave it
                try:
                    new = self.to_v11(self.to_plain(blob))
                except MigrateError:
                    raise
                except Exception as e:
                    self.n_fail += 1
                    warn("  %s.%s rowid=%s: %s" % (table, column, rowid, e))
                    continue
                con.execute("UPDATE %s SET %s=? WHERE rowid=?" % (table, column), (new, rowid))
                done += 1
            con.commit()
            info("  %s.%s: re-encrypted %d of %d" % (table, column, done, len(rows)))
        finally:
            con.close()


def find_cookie_db(profile_dir):
    """Relative path of the cookie DB in a profile (Network/Cookies or Cookies), or None."""
    for rel in (Path("Network") / "Cookies", Path("Cookies")):
        if (profile_dir / rel).exists():
            return rel
    return None


def consolidate_cookies(src_profile, dst_profile):
    """Move Windows' cookie DB to the path THIS Brave Origin reads.

    Modern Chromium (Brave on Windows and Brave Origin on Linux, verified on real
    data) keeps cookies in Default/Network/Cookies and IGNORES the old
    Default/Cookies. Copy the DB from the source to the canonical path and remove
    the other, so a single store remains. ``dst_profile`` is the working copy
    (incoming).
    """
    src_rel = find_cookie_db(src_profile)
    if src_rel is None:
        warn("  the Windows profile has no cookies: sessions not migrated.")
        return None
    dest_rel = find_cookie_db(dst_profile) or (Path("Network") / "Cookies")
    (dst_profile / dest_rel).parent.mkdir(parents=True, exist_ok=True)
    for suf in ("", "-journal", "-wal"):
        s = src_profile / (str(src_rel) + suf)
        d = dst_profile / (str(dest_rel) + suf)
        if s.exists():
            shutil.copy2(s, d)
        elif d.exists():
            d.unlink()  # stale dest sidecar, inconsistent with the DB just copied
    other = (Path("Network") / "Cookies") if dest_rel == Path("Cookies") else Path("Cookies")
    for suf in ("", "-journal", "-wal"):
        o = dst_profile / (str(other) + suf)
        if o.exists():
            o.unlink()  # store at the path Brave Origin ignores: remove it
    info("  cookies: consolidated from %s (Windows) into %s (Brave Origin)" % (src_rel, dest_rel))
    return dst_profile / dest_rel


def _one_secret(db, table, column):
    """First encrypted value (v20/v10) of a table, read-only, or None."""
    db = Path(db)
    if not db.exists():
        return None
    try:
        con = fsutil.connect_ro(db)
    except sqlite3.Error:
        return None
    try:
        if not con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone():
            return None
        for (v,) in con.execute("SELECT %s FROM %s" % (column, table)):
            if v and bytes(v)[:3] in (b"v20", b"v10"):
                return bytes(v)
    except sqlite3.Error:
        return None
    finally:
        con.close()
    return None


def _sample_secrets(profile_dir):
    """One sample secret per version present (for the trial decryption)."""
    profile_dir = Path(profile_dir)
    specs = []
    ck = find_cookie_db(profile_dir)
    if ck is not None:
        specs.append((ck, "cookies", "encrypted_value"))
    specs.append((Path("Login Data"), "logins", "password_value"))
    samples = {}
    for rel, table, col in specs:
        blob = _one_secret(profile_dir / rel, table, col)
        if blob:
            samples.setdefault(blob[:3], blob)
    return samples


def verify_keys(profile_dir, appbound, dpapi):
    """TRIAL decryption: a wrong key (or the wrong Windows profile's key) fails
    here, clearly, before touching the destination.

    Tries to decrypt one secret for each version present in the source. Returns
    (True, "") if everything decrypts, otherwise (False, reason). Read-only: it
    changes nothing."""
    samples = _sample_secrets(profile_dir)
    if not samples:
        return True, ""  # nothing encrypted to verify
    probe = Reencryptor(b"\x00" * 16, appbound, dpapi)  # the v11 key is not needed to decrypt
    for ver, blob in samples.items():
        try:
            probe.to_plain(blob)
        except MigrateError as e:
            return False, str(e)
        except Exception:
            return False, "the key does not match the %s secrets" % ver.decode("latin1", "replace")
    return True, ""


def migrate_profile(src_profile, dst_profile, dest_ud, reenc,
                    display_name=None, using_default_name=False, create=False):
    """Migrate ONE profile in a crash-safe way.

    Copies into a temporary folder ``<profile>.incoming-<ts>`` (under User Data,
    but not listed in Local State, so Brave does not load it), re-encrypts and
    normalizes permissions there, then installs it:
      - normal case: ATOMIC SWAP -- the current profile goes to a backup OUTSIDE
        User Data and the incoming takes its place; returns the backup path;
      - ``create``: there is no existing profile, so the incoming is simply moved
        into place (the caller then registers it in Local State); returns None.
    If anything fails before the move, the incoming is removed and nothing
    existing is touched.

    The clean-replace (instead of a merge) is necessary: the profile just created
    on Brave Origin's first launch already contains a Sessions/Session_<ts> newer
    than Windows'; a merge would let it win, losing Windows' windows/tabs.

    ``display_name`` (with ``using_default_name``) rewrites the incoming profile's
    Preferences name, so it does not keep the Windows name once in Brave Origin.
    """
    src_profile, dst_profile, dest_ud = Path(src_profile), Path(dst_profile), Path(dest_ud)
    incoming = fsutil.timestamped_sibling(dst_profile, "incoming")
    try:
        info("Copying the profile (cache and cookies excluded) from %s" % src_profile)
        fsutil.copytree_filtered(src_profile, incoming, SKIP_DIRS | COOKIE_FILES)

        info("Re-encrypting the secrets into Brave Origin's format (v11):")
        cookies = consolidate_cookies(src_profile, incoming)
        if cookies is not None:
            reenc.convert_column(cookies, "cookies", "encrypted_value")
        reenc.convert_column(incoming / "Login Data", "logins", "password_value")
        reenc.convert_column(incoming / "Login Data For Account", "logins", "password_value")
        reenc.convert_column(incoming / "Web Data", "credit_cards", "card_number_encrypted")
        reenc.convert_column(incoming / "Web Data", "token_service", "encrypted_token")

        if display_name is not None:
            profiles.set_profile_name(incoming / "Preferences", display_name, using_default_name)

        fsutil.normalize_perms(incoming)
        if create:
            os.rename(incoming, dst_profile)  # fresh profile: nothing to back up
            return None
        return fsutil.atomic_swap(dst_profile, incoming, dest_ud)
    except BaseException:
        if incoming.exists():
            shutil.rmtree(incoming, ignore_errors=True)
        raise
