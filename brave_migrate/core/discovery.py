"""Read-only discovery of what there is to migrate and where.

Finds mounted Windows (NTFS) partitions, the Brave installations inside them with
their profiles, and the Brave Origin profiles on Linux. Also produces a preview
(counts) of a profile and detects whether it holds encrypted secrets (i.e. whether
the Windows key will be needed).

Everything is read-only and error-tolerant: an unreadable file or a partition
without Brave must not break discovery, at worst it just does not appear. No
encryption, KWallet or Qt imports: so 'list' works even without python3-cryptography
installed.
"""

import json
import os
import re
import sqlite3
from pathlib import Path

from . import fsutil
from .model import DestProfile, Preview, WinProfile, WinSource

# Filesystems that may be a Windows partition. ntfs-3g shows up as "fuseblk"; the
# in-kernel driver as "ntfs3" (or "ntfs"). exFAT/other that goes through fuse is
# discarded later because it does not contain the Brave tree.
NTFS_FSTYPES = {"fuseblk", "ntfs", "ntfs3", "ntfs-3g"}

# Brave channels on Windows -> label. Only "stable" is supported by the migration;
# the others are shown but with a warning (key and format may differ).
BRAVE_CHANNELS = {
    "Brave-Browser": "stable",
    "Brave-Browser-Beta": "beta",
    "Brave-Browser-Nightly": "nightly",
    "Brave-Browser-Dev": "dev",
}

# Encrypted columns to inspect to tell which keys are needed (read-only).
# For cookies the path may be Network/Cookies or the old Cookies.
_SECRET_SPECS = (
    (("Network", "Cookies"), "cookies", "encrypted_value"),
    (("Cookies",), "cookies", "encrypted_value"),
    (("Login Data",), "logins", "password_value"),
    (("Login Data For Account",), "logins", "password_value"),
    (("Web Data",), "credit_cards", "card_number_encrypted"),
    (("Web Data",), "token_service", "encrypted_token"),
)


# --- error-tolerant helpers --------------------------------------------------

def _is_dir(p):
    try:
        return p.is_dir()
    except OSError:
        return False


def _safe_iterdir(p):
    try:
        return sorted(p.iterdir())
    except OSError:
        return []


def _unescape_mount(s):
    """Decode the octal escapes of /proc/mounts (\\040 space, \\011 tab...)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _read_json(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _info_cache(user_data):
    data = _read_json(Path(user_data) / "Local State") or {}
    return (data.get("profile", {}) or {}).get("info_cache", {}) or {}


def _profile_dirs(user_data):
    """Names of profile folders (those with 'Preferences'), excluding service
    profiles such as 'System Profile'/'Guest Profile'."""
    out = []
    for child in _safe_iterdir(Path(user_data)):
        if not _is_dir(child) or child.name in fsutil.RESERVED_PROFILE_NAMES:
            continue
        try:
            if (child / "Preferences").exists():
                out.append(child.name)
        except OSError:
            continue
    return out


# --- mounted NTFS partitions -------------------------------------------------

def ntfs_mounts():
    """Mountpoints of the mounted NTFS partitions, from /proc/mounts."""
    mounts = []
    try:
        with open("/proc/mounts", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return mounts
    for line in lines:
        parts = line.split()
        if len(parts) >= 3 and parts[2] in NTFS_FSTYPES:
            mp = Path(_unescape_mount(parts[1]))
            if mp not in mounts:
                mounts.append(mp)
    return mounts


# --- Windows sources ---------------------------------------------------------

def _win_profiles(user_data):
    info = _info_cache(user_data)
    profiles = []
    for d in _profile_dirs(user_data):
        meta = info.get(d, {}) or {}
        name = meta.get("name") or d
        profiles.append(WinProfile(
            dir_name=d,
            display_name=name,
            auto_name=bool(meta.get("is_using_default_name", False)),
            path=Path(user_data) / d,
        ))
    return profiles


def _user_from_path(user_data):
    """Windows user from the path (Users/<x>/AppData/...), or None for a loose copy
    that does not follow that structure."""
    parts = Path(user_data).parts
    try:
        return parts[parts.index("Users") + 1]
    except (ValueError, IndexError):
        return None


def _channel_of(user_data):
    """Brave channel from the parent folder of 'User Data'. A loose copy not under
    a channel folder is treated as 'stable' (for path A the user supplies the key,
    the channel does not matter)."""
    return BRAVE_CHANNELS.get(Path(user_data).parent.name, "stable")


def _source_from_userdata(user_data, mount, profiles=None):
    user_data = Path(user_data)
    if profiles is None:
        profiles = _win_profiles(user_data)
    return WinSource(
        user=_user_from_path(user_data) or "(chosen folder)",
        channel=_channel_of(user_data),
        user_data=user_data,
        mount=Path(mount),
        profiles=profiles,
    )


def _is_userdata(d):
    """True if the folder is a 'User Data' (has Local State or a profile)."""
    return (Path(d) / "Local State").exists() or bool(_profile_dirs(d))


def _is_profile(d):
    try:
        return (Path(d) / "Preferences").exists()
    except OSError:
        return False


def _sources_in_root(root):
    """Sources found with O(1) checks (no deep scan): the layout of a Windows
    partition, a 'BraveSoftware' folder at the root, or the root itself already
    being a 'User Data'. Suitable for mounts and partitions."""
    root = Path(root)
    found = []
    # 1) Windows partition: Users/*/AppData/Local/BraveSoftware/<channel>/User Data
    users = root / "Users"
    for udir in _safe_iterdir(users) if _is_dir(users) else []:
        local = udir / "AppData" / "Local" / "BraveSoftware"
        for chan in _safe_iterdir(local) if _is_dir(local) else []:
            if chan.name in BRAVE_CHANNELS and _is_dir(chan / "User Data"):
                found.append(_source_from_userdata(chan / "User Data", root))
    # 2) a copy of a BraveSoftware folder at the root (USB stick, local folder)
    bs = root / "BraveSoftware"
    for chan in _safe_iterdir(bs) if _is_dir(bs) else []:
        if chan.name in BRAVE_CHANNELS and _is_dir(chan / "User Data"):
            found.append(_source_from_userdata(chan / "User Data", root))
    # 3) the root itself is a User Data
    if not found and _is_userdata(root):
        found.append(_source_from_userdata(root, root))
    return [s for s in found if s.profiles]


def _find_user_data_walk(root, max_depth=6):
    """Look for 'User Data' folders (under a Brave channel folder) descending only
    a little: for a folder chosen by the user, not for a whole disk."""
    root = Path(root)
    base = len(root.parts)
    out = []
    for dirpath, dirnames, _files in os.walk(root, onerror=lambda e: None):
        d = Path(dirpath)
        if len(d.parts) - base >= max_depth:
            dirnames[:] = []
            continue
        if d.name == "User Data" and d.parent.name in BRAVE_CHANNELS:
            out.append(d)
            dirnames[:] = []  # do not descend into a profile
    return out


def candidate_roots():
    """Roots to inspect automatically: NTFS partitions plus mounted removable media
    (any filesystem: a USB stick with a copy)."""
    roots = list(ntfs_mounts())
    seen = {str(r) for r in roots}
    try:
        import getpass
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER", "")
    for base in ("/run/media/" + user, "/media/" + user, "/run/media", "/media", "/mnt"):
        for child in _safe_iterdir(Path(base)):
            if _is_dir(child) and str(child) not in seen:
                seen.add(str(child))
                roots.append(child)
    return roots


def find_sources(roots=None):
    """Brave installations found automatically (Windows partitions and mounted
    removable media). For a folder chosen by hand, see scan_root().

    Includes the non-stable channels (Beta/Nightly): it is up to the UI to warn.
    """
    roots = candidate_roots() if roots is None else [Path(r) for r in roots]
    sources, seen = [], set()
    for root in roots:
        for s in _sources_in_root(root):
            key = str(s.user_data)
            if key not in seen:
                seen.add(key)
                sources.append(s)
    return sources


def scan_root(root):
    """Interpret a folder chosen by the user as a Brave source.

    Covers: a single profile (has 'Preferences'); a 'User Data'; the layout of a
    Windows partition or of a 'BraveSoftware' copy; as a last resort, a shallow
    search for 'User Data' under the folder. Returns a list of WinSource (empty if
    nothing is found)."""
    root = Path(root)
    if _is_profile(root):
        ud = root.parent
        prof = _win_profiles(ud)
        prof = [p for p in prof if p.dir_name == root.name] or _win_profiles(ud)
        return [_source_from_userdata(ud, root, profiles=prof)]
    direct = _sources_in_root(root)
    if direct:
        return direct
    out, seen = [], set()
    for ud in _find_user_data_walk(root):
        s = _source_from_userdata(ud, root)
        if s.profiles and str(ud) not in seen:
            seen.add(str(ud))
            out.append(s)
    return out


# --- Brave Origin destinations ----------------------------------------------

def default_dest_ud():
    return Path(os.path.expanduser("~/.config/BraveSoftware/Brave-Origin"))


def find_dest_profiles(dest_ud=None):
    """Existing profiles in Brave Origin (possible destinations)."""
    dest_ud = default_dest_ud() if dest_ud is None else Path(dest_ud)
    info = _info_cache(dest_ud)
    out = []
    for d in _profile_dirs(dest_ud):
        meta = info.get(d, {}) or {}
        out.append(DestProfile(
            dir_name=d,
            display_name=meta.get("name") or d,
            auto_name=bool(meta.get("is_using_default_name", False)),
            path=dest_ud / d,
            active_time=meta.get("active_time"),
        ))
    return out


# --- profile preview ---------------------------------------------------------

def _scalar(db, sql):
    """First value of a query on a read-only SQLite DB, or None."""
    db = Path(db)
    if not db.exists():
        return None
    try:
        con = fsutil.connect_ro(db)
    except sqlite3.Error:
        return None
    try:
        row = con.execute(sql).fetchone()
        return row[0] if row else None
    except sqlite3.Error:
        return None
    finally:
        con.close()


def _count_bookmarks(path):
    data = _read_json(path)
    if data is None:
        return None
    total = 0
    stack = list((data.get("roots", {}) or {}).values())
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        if node.get("type") == "url":
            total += 1
        children = node.get("children")
        if isinstance(children, list):
            stack.extend(children)
    return total


def _count_extensions(ext_dir):
    if not _is_dir(ext_dir):
        return None
    return sum(1 for c in _safe_iterdir(ext_dir) if _is_dir(c))


def _cookie_db(profile_dir):
    for rel in (("Network", "Cookies"), ("Cookies",)):
        db = profile_dir.joinpath(*rel)
        if db.exists():
            return db
    return None


def _has_sessions(profile_dir):
    sess = profile_dir / "Sessions"
    if _is_dir(sess) and any(c.name.startswith(("Session_", "Tabs_")) for c in _safe_iterdir(sess)):
        return True
    return (profile_dir / "Current Session").exists() or (profile_dir / "Current Tabs").exists()


def scheme_prefixes(profile_dir):
    """Encryption prefixes (first 3 bytes) present in the profile's secrets.

    Used both to detect the source's secrets (v20/v10 -> key needed) and to warn
    if the destination is not already v11. It decrypts nothing."""
    profile_dir = Path(profile_dir)
    prefixes = set()
    for rel, table, col in _SECRET_SPECS:
        db = profile_dir.joinpath(*rel)
        if not db.exists():
            continue
        try:
            con = fsutil.connect_ro(db)
        except sqlite3.Error:
            continue
        try:
            if not con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone():
                continue
            for (v,) in con.execute("SELECT %s FROM %s" % (col, table)):
                if v:
                    prefixes.add(bytes(v)[:3])
        except sqlite3.Error:
            pass
        finally:
            con.close()
    return prefixes


def preview_profile(profile_dir):
    """Read-only preview of a profile (counts + which keys are needed)."""
    profile_dir = Path(profile_dir)
    cookie_db = _cookie_db(profile_dir)
    prefixes = scheme_prefixes(profile_dir)
    return Preview(
        bookmarks=_count_bookmarks(profile_dir / "Bookmarks"),
        history=_scalar(profile_dir / "History", "SELECT count(*) FROM urls"),
        passwords=_scalar(profile_dir / "Login Data", "SELECT count(*) FROM logins"),
        cookies=_scalar(cookie_db, "SELECT count(*) FROM cookies") if cookie_db else None,
        extensions=_count_extensions(profile_dir / "Extensions"),
        has_sessions=_has_sessions(profile_dir),
        needs_appbound=b"v20" in prefixes,
        needs_dpapi=b"v10" in prefixes,
    )
