"""Brave Origin's v11 encryption key, read from the user's keyring.

Brave on Linux keeps its 'Brave Safe Storage' password in whichever keyring its
password-store autodetect picked: KWallet on KDE, the freedesktop Secret Service
(gnome-keyring) on GNOME and most others. ``read_v11_key`` tries both backends,
so the tool runs unchanged across desktops; both derive the same AES-128 (v11)
key. The keyring is only ever read (never written).

Backends raise ``_BackendUnavailable`` when the backend itself is not reachable
(so the dispatcher moves on to the next) and a plain ``MigrateError`` when the
backend is there but cannot give the key yet (locked, or Brave never started) --
an actionable message the dispatcher surfaces as-is.
"""

import hashlib

from .errors import MigrateError

# Chromium/Brave's fixed IV for the v11 scheme (16 space bytes, 0x20).
V11_IV = bytes([0x20]) * 16

# Label Chromium/Brave gives the keyring entry; the same string on KWallet
# (folder 'Brave Keys') and on the Secret Service (item label).
_ENTRY = "Brave Safe Storage"
_KW_FOLDER = "Brave Keys"
_APP = "brave-win2linux"
_IFACE = "org.kde.KWallet"

_NOT_STARTED = (
    "the keyring has no '%s' entry: start Brave Origin once (and accept "
    "'Proceed with Origin for free on Linux'), then close it and rerun." % _ENTRY
)


class _BackendUnavailable(MigrateError):
    """The keyring backend itself is not reachable; try another one."""


def _derive(pw_bytes):
    """Brave's v11 key: PBKDF2-HMAC-SHA1 of the keyring password, salt
    'saltysalt', 1 iteration, 16 bytes (AES-128)."""
    return hashlib.pbkdf2_hmac("sha1", pw_bytes, b"saltysalt", 1, 16)


# --------------------------------------------------------------------------
# Public dispatcher
# --------------------------------------------------------------------------
def read_v11_key():
    """Derive Brave Origin's v11 key from the user's keyring.

    Tries KWallet (KDE), then the freedesktop Secret Service (GNOME and others).
    Returns the first backend that yields the key. If a backend is present but
    the key is not ready (locked keyring, or Brave never started), that
    actionable error is raised at once. Only if no backend is reachable at all
    is a combined message raised.
    """
    unavailable = []
    for name, backend in (("KWallet", v11_key_from_kwallet),
                          ("Secret Service", v11_key_from_secretservice)):
        try:
            return backend()
        except _BackendUnavailable as e:
            unavailable.append("%s: %s" % (name, e))
        # a plain MigrateError (locked / not started) propagates: it is the
        # authoritative answer from a backend that *is* there.
    raise MigrateError(
        "No keyring is reachable (KWallet or freedesktop Secret Service). Run "
        "the tool from a terminal inside your desktop session.\n  - "
        + "\n  - ".join(unavailable))


# --------------------------------------------------------------------------
# KWallet (KDE) over D-Bus
# --------------------------------------------------------------------------
def v11_key_from_kwallet():
    """Read 'Brave Safe Storage' (folder 'Brave Keys') from KWallet over D-Bus
    and derive the v11 key. The key is unique per installation: all Brave Origin
    profiles share it."""
    try:
        import dbus
    except ImportError as e:
        raise _BackendUnavailable("python3-dbus not installed (%s)" % e)
    try:
        bus = dbus.SessionBus()
    except Exception as e:
        raise _BackendUnavailable("no session bus (%s)" % e)
    try:
        kw = bus.get_object("org.kde.kwalletd6", "/modules/kwalletd6")
        wallet = str(kw.networkWallet(dbus_interface=_IFACE)) or "kdewallet"
        h = int(kw.open(wallet, 0, _APP, dbus_interface=_IFACE))
    except Exception as e:
        raise _BackendUnavailable("kwalletd6 not reachable (%s)" % e)
    try:
        if h < 0:
            raise MigrateError("KWallet will not open (wallet locked?). Unlock it and retry.")
        if not bool(kw.hasEntry(h, _KW_FOLDER, _ENTRY, _APP, dbus_interface=_IFACE)):
            raise MigrateError(_NOT_STARTED)
        pw = str(kw.readPassword(h, _KW_FOLDER, _ENTRY, _APP, dbus_interface=_IFACE)).encode()
    except MigrateError:
        raise
    except Exception as e:
        raise MigrateError("Error reading KWallet over D-Bus: %s" % e)
    return _derive(pw)


# --------------------------------------------------------------------------
# freedesktop Secret Service (gnome-keyring on GNOME; KDE exposes it too via
# org.kde.secretservicecompat)
# --------------------------------------------------------------------------
def _is_brave_item(item):
    """Match Brave's 'Brave Safe Storage' secret across backends. gnome-keyring
    labels it 'Brave Safe Storage'; KDE's secretservicecompat bridges the KWallet
    entry as '<folder>/Brave Safe Storage' and carries the entry name in the
    'user' attribute. Chromium's own 'Chromium Safe Storage' is not matched."""
    label = item.get_label()
    if label == _ENTRY or label.endswith("/" + _ENTRY):
        return True
    try:
        return item.get_attributes().get("user") == _ENTRY
    except Exception:
        return False


def v11_key_from_secretservice():
    """Read the 'Brave Safe Storage' item from the freedesktop Secret Service
    and derive the v11 key. Finds the item by label across the unlocked
    collections; never forces an unlock prompt (a locked keyring is reported
    instead)."""
    try:
        import secretstorage
    except ImportError as e:
        raise _BackendUnavailable("python3-secretstorage not installed (%s)" % e)
    try:
        conn = secretstorage.dbus_init()
    except Exception as e:
        raise _BackendUnavailable("no Secret Service on the session bus (%s)" % e)

    locked_seen = False
    try:
        for coll in secretstorage.get_all_collections(conn):
            for item in coll.get_all_items():
                if not _is_brave_item(item):
                    continue
                if item.is_locked():
                    locked_seen = True
                    continue
                return _derive(item.get_secret())
    except _BackendUnavailable:
        raise
    except Exception as e:
        raise MigrateError("Error reading the Secret Service keyring: %s" % e)

    if locked_seen:
        raise MigrateError(
            "Found '%s' but the keyring is locked. Unlock it (open KeePassXC / "
            "the keyring, or re-login) and retry." % _ENTRY)
    raise MigrateError(_NOT_STARTED)
