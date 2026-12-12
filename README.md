# brave-win2linux

Migrate a **Brave browser profile from Windows to Brave Origin on Linux** — including
the parts most tools drop: **cookies, sessions, saved passwords and form data**,
re-encrypted so you stay logged in and your open tabs come back.

## What it does

Copies a Brave profile (bookmarks, history, extensions, settings, Local Storage) and
**re-encrypts the secrets** from Windows' format to Linux's:

- Windows: **App-Bound Encryption** (`v20`, AES-256-GCM) and legacy **DPAPI** (`v10`).
- Linux (Brave Origin): `v11`, AES-128-CBC with a key stored in your keyring.

It does not log you out: cookies and sessions are carried over, so sites stay signed in
and Brave restores your windows and tabs.

## Requirements

On Linux, where you run the migrator:

- Python 3 with **cryptography** — `dnf install python3-cryptography`
- a keyring backend: **KWallet** (`python3-dbus`) or the freedesktop/GNOME
  **Secret Service** (`python3-secretstorage`)
- **kdialog** for the guided GUI — `dnf install kdialog` (works on GNOME too; just
  install the package)
- *offline key path only:* **impacket** + **pycryptodomex** —
  `dnf install python3-impacket python3-pycryptodomex`

On Windows, only if you export the key there (see below): Python 3 with **comtypes**.
See [windows/README.md](windows/README.md).

## The Windows encryption key

Since v20, Brave's secrets can only be decrypted with a key that, on Windows, only
Brave's elevation service can unwrap. You provide that key in one of two ways:

1. **Export it on Windows** (while that PC is in use) with the scripts in
   [windows/](windows/) → you get `brave_appbound_key.hex` (and, if present,
   `brave_dpapi_key.hex`). Copy them to Linux.
2. **Derive it offline** from the mounted Windows partition (dual boot), without booting
   Windows — the migrator asks for your Windows **login password**, used only in memory
   to unlock the on-disk keys and never stored. Needs impacket + pycryptodomex.

## Usage

Run it **as your user** (not root), with Brave Origin **closed**. Start Brave Origin once
first, accept *"Proceed with Origin for free on Linux"*, then close it — this creates the
destination profile and the keyring entry.

Guided (GUI):

```
python3 -m brave_migrate
```

It lists the Brave profiles found on mounted Windows partitions (or lets you point to a
local copy), lets you pick a destination — an existing Brave Origin profile or a **new one
it creates for you** — shows a preview of what will be migrated, then asks for the key.

Scripted (CLI): set `BRAVE_SRC` (or run outside a graphical session) to use environment
variables instead of the wizard:

```
BRAVE_SRC=".../Users/<name>/AppData/Local/BraveSoftware/Brave-Browser/User Data" \
BRAVE_KEY="$HOME/brave_appbound_key.hex" \
python3 -m brave_migrate
```

`--list` prints what it would find (sources, destinations, best match) and migrates
nothing. Run `python3 -m brave_migrate --help` for all the variables.

## Safety

- **Reads the Windows partition, never writes to it.** A read-only mount is fine.
- Key material and your password stay **in memory only**: nothing is copied to your home,
  core dumps are disabled, and temporary registry hives live on tmpfs (mode 0600).
- This migrates **your own** profile with **your own** password. It does not, and cannot,
  recover a password you do not know — it migrates Brave, it does not break into it.
- An existing destination profile is replaced only after a full re-encrypted copy is ready
  (atomic swap), and the previous one is kept in a timestamped backup. Creating a new
  profile overwrites nothing.

## Acknowledgements

The offline key-derivation path adapts
**[rviach/chrome-offline-to-brave](https://github.com/rviach/chrome-offline-to-brave)**
(MIT). The Chrome 137+ KSP (flag `0x03`) handling follows public research by SpecterOps
(2025) and aabston (2026). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

"Brave" is a trademark of Brave Software, Inc. This is an independent, unofficial tool.

## License

MIT — see [LICENSE](LICENSE).
