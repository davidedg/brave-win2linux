"""Command-line interface, driven by environment variables.

Reproduces the original converter's behaviour (same variables),
plus the fixes: 0700/0600 permissions, backup+atomic swap instead of rmtree, v11
prefix check on the destination.
"""

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from ..core import discovery, fsutil, matching
from ..core.errors import MigrateError
from ..core.logutil import info, ok, warn
from ..core.winkey import load_key_hex

HELP = """\
Migrate the Brave profile from Windows to Brave Origin.

Run it AS THE USER (not with sudo), from a terminal inside the Plasma session:
it needs the keyring (KWallet or Secret Service) over D-Bus. Brave Origin must be CLOSED.

Environment variables:
  BRAVE_SRC        Brave's "User Data" folder on Windows (mounted from NTFS), or
                   directly the profile folder. Required.
  BRAVE_KEY        file with the App-Bound (v20) key in hex (from Windows).
                   Required if the profile has v20 secrets (the normal case).
  BRAVE_DPAPI_KEY  file with the DPAPI (v10) key in hex. Only if v10 secrets are present.
  BRAVE_PROFILE    profile name (default "Default").
  BRAVE_DEST       Brave Origin's "User Data" folder
                   (default ~/.config/BraveSoftware/Brave-Origin).

The destination profile is replaced; the previous one is kept in a backup next to
it (Brave-Origin.bak-<date>).

If you do not set BRAVE_SRC and you are in a graphical session, the GUIDED WIZARD
starts (kdialog): no paths to type. Setting BRAVE_SRC instead forces the
environment-variable mode below.

Modes:
  --gui    force the guided wizard (kdialog), even with the variables set.
  --list   list (read-only) the Windows sources on the mounted partitions and the
           Brave Origin profiles, with the suggested match. Migrates nothing.
"""


def _die(msg):
    tty = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    print(("\033[1;31m[FAIL]\033[0m " if tty else "[FAIL] ") + msg)
    return 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if any(a in ("-h", "--help") for a in argv):
        print(HELP)
        return 0
    try:
        if "--list" in argv:
            return _do_list()
        if "--gui" in argv or (not os.environ.get("BRAVE_SRC") and _graphical()):
            return _run_gui()
        return _run()
    except MigrateError as e:
        return _die(str(e))


def _graphical():
    return bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))


def _run_gui():
    try:
        from . import wizard
        from .kdialog import KdialogFrontend, KdialogUnavailable
    except ImportError as e:
        raise MigrateError("Missing Python dependencies (%s): sudo dnf install python3-cryptography python3-dbus" % e)
    try:
        fe = KdialogFrontend()
    except KdialogUnavailable as e:
        raise MigrateError(str(e))
    return wizard.run_wizard(fe)


def _fmt_time(ts):
    if not ts:
        return "never"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return "n/a"


def _fmt_count(n):
    return "n/a" if n is None else str(n)


def _preview_line(prev):
    secrets = []
    if prev.needs_appbound:
        secrets.append("App-Bound")
    if prev.needs_dpapi:
        secrets.append("DPAPI")
    tag = ("keys needed: " + "+".join(secrets)) if secrets else "no encrypted secret"
    return ("bookmarks:%s history:%s passwords:%s cookies:%s extensions:%s tabs:%s  [%s]" % (
        _fmt_count(prev.bookmarks), _fmt_count(prev.history), _fmt_count(prev.passwords),
        _fmt_count(prev.cookies), _fmt_count(prev.extensions),
        "yes" if prev.has_sessions else "no", tag))


def _do_list():
    """Read-only listing: sources, destinations, matches. Migrates nothing."""
    dest_ud = Path(os.environ.get("BRAVE_DEST") or discovery.default_dest_ud())
    sources = discovery.find_sources()
    dests = discovery.find_dest_profiles(dest_ud)

    print("Windows sources (mounted partitions and removable media):")
    if not sources:
        print("  none. In dual boot, mount the Windows partition and try again.")
    for s in sources:
        extra = "" if s.channel == "stable" else "  [%s channel: NOT supported]" % s.channel
        print("  [%s]  user '%s'  Brave %s%s" % (s.mount, s.user, s.channel, extra))
        for p in s.profiles:
            auto = " (automatic name)" if p.auto_name else ""
            print("    - %-18s '%s'%s" % (p.dir_name, p.display_name, auto))
            print("        %s" % _preview_line(discovery.preview_profile(p.path)))

    print("")
    print("Brave Origin profiles (destination %s):" % dest_ud)
    if not dests:
        print("  none. Start Brave Origin once (accept the free tier) and close it.")
    for d in dests:
        auto = " (automatic name)" if d.auto_name else ""
        print("    - %-18s '%s'%s  last used: %s"
              % (d.dir_name, d.display_name, auto, _fmt_time(d.active_time)))

    if sources and dests:
        print("")
        print("Suggested matches (the user always confirms them):")
        for s in sources:
            if s.channel != "stable":
                continue
            for p in s.profiles:
                m = matching.best_match(p, dests)
                target = ("%s '%s'" % (m.dest.dir_name, m.dest.display_name)) if m.dest else "-"
                flag = "safe" if m.confident else "CONFIRM"
                print("    %s / %s '%s'  ->  %s   [%s: %s]"
                      % (s.user, p.dir_name, p.display_name, target, flag, m.reason))
    return 0


def _run():
    # Import here (not at the top): so --help and --list work even without python3-cryptography.
    try:
        from ..core import convert
        from ..core.keyring_v11 import read_v11_key
    except ImportError as e:
        raise MigrateError("Missing Python dependencies (%s): sudo dnf install python3-cryptography python3-dbus" % e)

    os.umask(0o077)  # files created during the migration are not readable by others

    if os.geteuid() == 0:
        raise MigrateError(
            "Do NOT run with sudo/root: the user's KWallet is required. Run from a terminal in Plasma."
        )

    src = os.environ.get("BRAVE_SRC")
    if not src:
        raise MigrateError("BRAVE_SRC is not set (the Windows profile folder). See --help.")
    profile = os.environ.get("BRAVE_PROFILE", "Default")
    fsutil.validate_profile_name(profile)
    dest_ud = Path(os.environ.get("BRAVE_DEST", os.path.expanduser("~/.config/BraveSoftware/Brave-Origin")))

    src = Path(src)
    src_profile = src / profile if (src / profile).is_dir() else src
    if not (src_profile / "Preferences").exists():
        raise MigrateError(
            "No Brave profile found in %s (missing 'Preferences'). Point BRAVE_SRC at Windows' "
            "'User Data' folder or directly at the profile." % src_profile
        )

    dst_profile = dest_ud / profile
    if not dst_profile.exists():
        raise MigrateError(
            "Brave Origin profile missing: %s\n"
            "Start Brave Origin once (accept the free tier) and close it." % dst_profile
        )

    leftovers, _ = fsutil.find_leftovers(dest_ud)
    if leftovers:
        warn("Leftovers from an interrupted migration: %s (remove them by hand if not needed)."
             % ", ".join(p.name for p in leftovers))

    # Brave Origin must be closed.
    running = subprocess.run(
        ["pgrep", "-u", str(os.getuid()), "-f", "brave-origin/brave"],
        stdout=subprocess.DEVNULL,
    ).returncode == 0
    if running:
        raise MigrateError("Brave Origin is running: close it completely before migrating.")

    # Warn if the destination uses a scheme other than v11 (possible future Brave).
    nonv11 = discovery.scheme_prefixes(dst_profile) - {b"v11", b""}
    if nonv11:
        warn("The destination contains non-v11 secrets (%s): Brave Origin may use a scheme "
             "different from the expected one; check the result after the migration."
             % ", ".join(sorted(p.decode("latin1", "replace") for p in nonv11)))

    v11key = read_v11_key()
    appbound = load_key_hex(os.environ.get("BRAVE_KEY"))
    dpapi = load_key_hex(os.environ.get("BRAVE_DPAPI_KEY"))
    if not appbound:
        warn("BRAVE_KEY is not set: if the profile has v20 secrets the migration will stop.")

    # Keep the migrated profile's shown name consistent with the destination's
    # Local State entry (the Windows copy carries the Windows name otherwise).
    dmeta = {d.dir_name: d for d in discovery.find_dest_profiles(dest_ud)}.get(profile)
    reenc = convert.Reencryptor(v11key, appbound, dpapi)
    backup = convert.migrate_profile(
        src_profile, dst_profile, dest_ud, reenc,
        display_name=(dmeta.display_name if dmeta else None),
        using_default_name=(dmeta.auto_name if dmeta else False))

    ok("Migration complete: v20=%d, v10=%d, failed=%d." % (reenc.n_v20, reenc.n_v10, reenc.n_fail))
    if reenc.n_fail:
        warn("Some values did not decrypt: wrong key or different Brave version.")
    info("Previous profile saved in: %s" % backup)
    print("Start Brave Origin and check cookies/sessions, passwords and bookmarks.")
    print("Note: some protected settings (search engine, home page) or Windows Hello passkeys "
          "may not transfer; Windows download paths must be set again.")
    return 0
