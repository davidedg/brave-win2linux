"""Data types shared between discovery, matching and the UI.

Data only (dataclasses), no logic: they describe what was found on the Windows
disk (sources) and in Brave Origin (destinations), plus a profile preview. No
encryption, KWallet or Qt imports.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class WinProfile:
    """A profile inside a Windows Brave installation."""
    dir_name: str          # folder on disk ("Default", "Profile 1")
    display_name: str      # shown name (info_cache), or dir_name if absent
    auto_name: bool        # True if the name is automatic (is_using_default_name)
    path: Path             # profile folder (User Data / dir_name)


@dataclass
class WinSource:
    """A Brave installation found on a mounted Windows partition."""
    user: str              # Windows user (Users/<user>)
    channel: str           # "stable" | "beta" | "nightly" | "dev"
    user_data: Path        # .../User Data
    mount: Path            # mountpoint of the NTFS partition
    profiles: List[WinProfile] = field(default_factory=list)


@dataclass
class DestProfile:
    """An existing profile in Brave Origin on Linux (a possible destination)."""
    dir_name: str
    display_name: str
    auto_name: bool
    path: Path
    active_time: Optional[float]  # last use (Unix epoch), or None


@dataclass
class Preview:
    """Read-only counts of a profile and which keys are needed.

    Counts are ints, or None when the datum is unreadable (missing DB, missing
    table, unreadable file): the preview informs, it must not fail.
    """
    bookmarks: Optional[int]
    history: Optional[int]
    passwords: Optional[int]
    cookies: Optional[int]
    extensions: Optional[int]
    has_sessions: bool          # there are saved tabs/windows to restore
    needs_appbound: bool        # v20 secrets present (App-Bound key needed)
    needs_dpapi: bool           # v10 secrets present (DPAPI key needed)

    @property
    def has_secrets(self):
        return self.needs_appbound or self.needs_dpapi


@dataclass
class Match:
    """Destination proposed for a source, with its confidence level."""
    dest: Optional[DestProfile]
    confident: bool        # True = safe match (can be preselected without doubt)
    reason: str            # short explanation, for the user
