"""Windows encryption keys provided as a file (path A).

Reads the App-Bound (v20) or DPAPI (v10) key already extracted on Windows, in
hex. Path B (offline derivation from the disk) will be a second provider behind
the same idea, in a later phase.
"""

from pathlib import Path

from .errors import MigrateError


def load_key_hex(path):
    """Read an AES-256 (32-byte) key in hex from a file.

    Returns the key bytes, or None if ``path`` is missing/empty.
    """
    if not path:
        return None
    data = Path(path).read_text().strip()
    try:
        key = bytes.fromhex(data)
    except ValueError:
        raise MigrateError("%s does not contain valid hex" % path)
    if len(key) != 32:
        raise MigrateError("%s: %d-byte key, expected 32" % (path, len(key)))
    return key
