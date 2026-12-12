"""Guided wizard: the migration flow, independent of the interface.

Talks only to a Frontend (see frontend.py): kdialog today, PySide6 tomorrow, a
scripted frontend in tests. All the "heavy" logic is in the core; here there is
only the order of the steps and the already-agreed safety decisions:

- one profile at a time, chosen by the user (the tool helps, it does not force);
- the Brave Origin profiles that are not chosen are never touched;
- no writing to the Windows partition (read only);
- the key is verified with a trial decryption BEFORE touching the destination;
  one key per Windows installation, kept only in memory.

The key step, for now, uses the file extracted on Windows (path A). Path B
(offline derivation from the disk) will plug in here in phase 4, behind the same
"where do I get the key from?" question.
"""

import os
import subprocess
from datetime import datetime
from pathlib import Path

from ..core import convert, discovery, fsutil, matching, profiles, winkey_offline
from ..core.errors import MigrateError
from ..core.keyring_v11 import read_v11_key
from ..core.model import DestProfile
from ..core.winkey import load_key_hex


def _brave_running():
    return subprocess.run(
        ["pgrep", "-u", str(os.getuid()), "-f", "brave-origin/brave"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode == 0


def _fmt_count(n):
    return "n/a" if n is None else str(n)


def _fmt_time(ts):
    if not ts:
        return "never"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return "n/a"


def _counts(prev):
    return ("bookmarks %s, history %s, passwords %s, cookies %s, extensions %s, open tabs: %s"
            % (_fmt_count(prev.bookmarks), _fmt_count(prev.history), _fmt_count(prev.passwords),
               _fmt_count(prev.cookies), _fmt_count(prev.extensions),
               "yes" if prev.has_sessions else "no"))


def _src_labels(entries):
    out = []
    for s, p in entries:
        auto = " (automatic name)" if p.auto_name else ""
        out.append("%s / %s  '%s'%s  (from %s)" % (s.user, p.dir_name, p.display_name, auto, s.mount))
    return out


def _dest_labels(dests, used):
    out = []
    for d in dests:
        auto = " (automatic name)" if d.auto_name else ""
        mark = "  [already used in this session]" if d.dir_name in used else ""
        out.append("%s  '%s'%s%s" % (d.dir_name, d.display_name, auto, mark))
    return out


def _secret_line(prev):
    secrets = []
    if prev.needs_appbound:
        secrets.append("App-Bound (v20)")
    if prev.needs_dpapi:
        secrets.append("DPAPI (v10)")
    return ("Encrypted secrets: " + ", ".join(secrets)) if secrets else "No encrypted secret."


def _preview_text(src, prof, prev, dest, dprev):
    return (
        "You are about to migrate:\n"
        "  from: Windows user '%s' - profile '%s' ('%s')\n"
        "        (source: %s)\n"
        "  to:   Brave Origin - profile '%s' ('%s')\n\n"
        "Source content:\n  %s\n  %s\n\n"
        "The destination profile '%s' (last used: %s) will be REPLACED.\n"
        "It currently holds:\n"
        "  %s\n\n"
        "It is not deleted: it goes to a backup next to User Data\n"
        "(Brave-Origin.bak-<date>) and stays recoverable.\n\n"
        "Proceed with this profile?"
        % (
            src.user, prof.dir_name, prof.display_name,
            prof.path,
            dest.dir_name, dest.display_name,
            _counts(prev), _secret_line(prev),
            dest.dir_name, _fmt_time(dest.active_time),
            _counts(dprev),
        )
    )


def _create_preview_text(src, prof, prev, dest):
    return (
        "You are about to migrate:\n"
        "  from: Windows user '%s' - profile '%s' ('%s')\n"
        "        (source: %s)\n"
        "  to:   a NEW Brave Origin profile\n"
        "        name:   '%s'\n"
        "        folder: %s\n\n"
        "Source content:\n  %s\n  %s\n\n"
        "No existing profile is replaced; the new profile is added to Brave Origin.\n\n"
        "Proceed with this profile?"
        % (
            src.user, prof.dir_name, prof.display_name,
            prof.path,
            dest.display_name, dest.dir_name,
            _counts(prev), _secret_line(prev),
        )
    )


def _new_dest(fe, prof, dest_ud, dests):
    """Ask for the name of a new destination profile and pick a free folder.
    Returns a DestProfile describing the profile to create, or None if cancelled."""
    existing = {d.display_name for d in dests}
    suggest = prof.display_name
    if prof.auto_name or suggest in existing:
        # an automatic Windows name, or a clash with an existing profile: make it
        # tell-apart-able, but let the user edit it.
        suggest = "%s (Windows)" % prof.display_name
    name = fe.input_text(
        "Name for the NEW Brave Origin profile (as shown in Brave):", suggest)
    if name is None:
        return None
    name = name.strip()
    if not name:
        fe.error("Empty name: the new profile was not created.")
        return None
    dir_name = profiles.choose_dest_dirname(dest_ud, preferred=prof.dir_name)
    return DestProfile(dir_name=dir_name, display_name=name, auto_name=False,
                       path=dest_ud / dir_name, active_time=None)


def _keys_from_file(fe, prev):
    """Path A: the user provides the key files extracted on Windows.
    Returns a candidate (appbound, dpapi), or None if cancelled."""
    f = fe.open_file("Select the App-Bound key file (.hex) exported on Windows")
    if not f:
        return None
    try:
        appbound = load_key_hex(f)
    except MigrateError as e:
        fe.error(str(e))
        return None
    dpapi = None
    if prev.needs_dpapi:
        fd = fe.open_file("Select the DPAPI key file (.hex) exported on Windows (v10 secrets)")
        if not fd:
            return None
        try:
            dpapi = load_key_hex(fd)
        except MigrateError as e:
            fe.error(str(e))
            return None
    return appbound, dpapi


def _keys_from_disk(fe, offline, prev):
    """Path B: derive the key offline from the mounted Windows disk, using the
    Windows login password (kept only in memory). Returns (appbound, dpapi)."""
    if not winkey_offline.offline_deps_available():
        fe.error(
            "Extracting the key from the disk needs extra packages:\n"
            "  sudo dnf install python3-impacket python3-pycryptodomex\n\n"
            "You can instead use the key file (.hex) exported on Windows.")
        return None
    pw = fe.password(
        "Windows login password of user '%s'\n"
        "(used only to unlock the keys on the mounted disk; never saved)" % offline.user)
    if pw is None:
        return None
    try:
        return winkey_offline.derive_keys_offline(offline, pw, want_dpapi=prev.needs_dpapi)
    except MigrateError as e:
        fe.error(str(e))
        return None


def _obtain_keys(fe, src, prof, prev):
    """Get the decryption key and confirm it with a trial decryption.

    Offers two ways to provide it: the key file exported on Windows (path A), or
    deriving it offline from the mounted Windows disk (path B, only when the disk
    inputs are present). Either way the same key is verified before use. Returns
    (appbound, dpapi) or None if the user gives up.
    """
    try:
        offline = winkey_offline.locate_offline_inputs(src.user_data)
    except Exception:
        offline = None

    deps_ok = winkey_offline.offline_deps_available()
    while True:
        if offline is not None:
            disk_label = "Extract it from the Windows disk now (asks your Windows password)"
            if not deps_ok:
                disk_label += " -- needs python3-impacket"
            ci = fe.choose(
                "How do you want to provide the decryption key?",
                ["Use the key file (.hex) exported on Windows", disk_label],
                preselect_index=0)
            if ci is None:
                return None
            got = _keys_from_disk(fe, offline, prev) if ci == 1 else _keys_from_file(fe, prev)
        else:
            got = _keys_from_file(fe, prev)

        if got is not None:
            appbound, dpapi = got
            ok, why = convert.verify_keys(prof.path, appbound, dpapi)
            if ok:
                return appbound, dpapi
            msg = ("The key does not decrypt this profile's secrets:\n  %s\n\n"
                   "It may be the wrong file or password. Try again?" % why)
        else:
            msg = "No key obtained. Try again?"
        if not fe.confirm(msg):
            return None


def _pick_from_folder(fe):
    """Source pointed to by hand: useful for a local copy (not on a detected
    partition). Returns (WinSource, WinProfile) or None."""
    d = fe.open_dir("Select a folder with a Brave profile (local copy or USB stick)")
    if not d:
        return None
    manual = [(s, p) for s in discovery.scan_root(d) for p in s.profiles]
    if not manual:
        fe.error("No Brave profile found in that folder.\n\n"
                 "Point to the 'User Data' folder, a profile (e.g. 'Default'), or the folder "
                 "copied from ...\\BraveSoftware\\Brave-Browser\\User Data.")
        return None
    if len(manual) == 1:
        return manual[0]
    i = fe.choose("Profile found in the folder (choose):", _src_labels(manual), preselect_index=0)
    return manual[i] if i is not None else None


def run_wizard(fe):
    """Run the guided wizard on a Frontend. Returns an exit code."""
    os.umask(0o077)
    if os.geteuid() == 0:
        fe.error("Do not run the migration as root: your user's keyring (KWallet) is required. "
                 "Open it from a terminal in your Plasma session.")
        return 1

    dest_ud = Path(os.environ.get("BRAVE_DEST") or discovery.default_dest_ud())
    dests = discovery.find_dest_profiles(dest_ud)
    if not dests:
        fe.error("No Brave Origin profiles found in\n%s\n\n"
                 "Start Brave Origin once (accept 'Proceed with Origin for free on Linux') "
                 "and close it, then try again." % dest_ud)
        return 1
    if _brave_running():
        fe.error("Brave Origin is running: close it completely before migrating.")
        return 1

    leftovers, _ = fsutil.find_leftovers(dest_ud)
    if leftovers:
        fe.info("Note: there are leftovers from an interrupted migration:\n  %s\n"
                "You can remove them by hand if you do not need them." % "\n  ".join(p.name for p in leftovers))

    try:
        v11key = read_v11_key()
    except MigrateError as e:
        fe.error(str(e))
        return 1

    key_cache = {}   # Windows installation -> (appbound, dpapi): asked once
    used = set()     # destination folders already used in this session
    shown_nonstable = False
    MANUAL = "Choose another folder with a Brave profile (local copy, USB stick)..."

    while True:
        sources = discovery.find_sources()
        entries = [(s, p) for s in sources if s.channel == "stable" for p in s.profiles]
        nonstable = sorted({s.channel for s in sources if s.channel != "stable"})
        if nonstable and not shown_nonstable:
            fe.info("Ignoring the unsupported Brave channels (the stable channel is needed): %s."
                    % ", ".join(nonstable))
            shown_nonstable = True

        labels = _src_labels(entries) + [MANUAL]
        prompt = ("Which Windows profile do you want to migrate?" if entries else
                  "No profile found automatically.\nPoint to a folder with a Brave profile.")
        si = fe.choose(prompt, labels, preselect_index=0)
        if si is None:
            break
        if si == len(entries):   # last item: choose a folder by hand
            picked = _pick_from_folder(fe)
            if picked is None:
                continue
            src, prof = picked
        else:
            src, prof = entries[si]

        m = matching.best_match(prof, dests)
        pre = dests.index(m.dest) if (m.dest in dests) else 0
        hint = ("Suggested: %s - %s" % (m.dest.dir_name, m.reason)) if m.dest else m.reason
        CREATE_NEW = "Create a NEW Brave Origin profile for this"
        di = fe.choose("Which Brave Origin profile do I move it into?\n(%s)" % hint,
                       _dest_labels(dests, used) + [CREATE_NEW], preselect_index=pre)
        if di is None:
            break
        creating = (di == len(dests))
        if creating:
            dest = _new_dest(fe, prof, dest_ud, dests)
            if dest is None:
                if fe.confirm("Do you want to choose another profile to migrate?"):
                    continue
                break
        else:
            dest = dests[di]

        prev = discovery.preview_profile(prof.path)
        if creating:
            proceed = fe.confirm(_create_preview_text(src, prof, prev, dest))
        else:
            dprev = discovery.preview_profile(dest.path)
            proceed = fe.confirm(_preview_text(src, prof, prev, dest, dprev))
        if not proceed:
            if fe.confirm("Do you want to choose another profile to migrate?"):
                continue
            break

        appbound = dpapi = None
        if prev.has_secrets:
            ckey = str(src.user_data)  # one Windows installation = one key (profiles share it)
            if ckey in key_cache:
                appbound, dpapi = key_cache[ckey]
            else:
                got = _obtain_keys(fe, src, prof, prev)
                if got is None:
                    if fe.confirm("No key provided. Do you want to choose another profile?"):
                        continue
                    break
                appbound, dpapi = got
                key_cache[ckey] = got
        else:
            fe.info("This profile has no encrypted secrets: migrating the rest without a key.")

        if _brave_running():
            fe.error("Brave Origin opened in the meantime: close it completely and try again.")
            if fe.confirm("Have you closed Brave Origin? Retry this profile?"):
                # the key is already cached: it will not be asked again
                continue
            break

        reenc = convert.Reencryptor(v11key, appbound, dpapi)
        try:
            backup = convert.migrate_profile(
                prof.path, dest.path, dest_ud, reenc,
                display_name=dest.display_name, using_default_name=dest.auto_name,
                create=creating)
        except MigrateError as e:
            fe.error("Migration failed:\n%s\n\nThe destination was not changed." % e)
            if fe.confirm("Do you want to try another profile?"):
                continue
            break

        if creating:
            try:
                ls_backup = profiles.register_profile(dest_ud, dest.dir_name, dest.display_name)
            except MigrateError as e:
                fe.error(
                    "The profile data was copied to folder '%s', but it could NOT be registered "
                    "in Local State:\n%s\n\nThe data is safe, but the profile is not visible in "
                    "Brave yet. You can retry, or remove that folder." % (dest.dir_name, e))
                if fe.confirm("Do you want to try another profile?"):
                    continue
                break
            dests.append(dest)   # now a real destination: visible to later matches / 'used'
            where = ("New profile created: folder '%s', name '%s'.\n"
                     "Local State backup:\n  %s" % (dest.dir_name, dest.display_name, ls_backup))
        else:
            where = "Previous profile saved in:\n  %s" % backup

        used.add(dest.dir_name)
        warn = ("\nWarning: %d values did not decrypt." % reenc.n_fail) if reenc.n_fail else ""
        fe.info(
            "Migration complete.\n"
            "  re-encrypted: v20=%d, v10=%d, failed=%d%s\n\n"
            "%s\n\n"
            "Start Brave Origin and check cookies/sessions, passwords and bookmarks. Some protected "
            "settings (search engine, home page) may not transfer.\n\n"
            "Reminder: if you used a USB stick with the keys, remove it and keep it safe."
            % (reenc.n_v20, reenc.n_v10, reenc.n_fail, warn, where)
        )

        if not fe.confirm("Do you want to migrate another profile?"):
            break

    return 0
