# windows/ -- extracting Brave's keys (Windows side)

These files run **on Windows**, before migrating the Brave profile to Linux. They extract the
keys Brave uses to encrypt cookies, sessions and passwords, so that the Linux migrator (**brave-win2linux**) can decrypt them again and re-encrypt
them into Brave Origin's format.

Why extraction must be done on Windows: since v20 Brave encrypts secrets with **App-Bound
Encryption**, and the key can only be decrypted by Brave's elevation service, on the same
Windows installation. On Linux you would only get the encrypted blob, useless without the key.

- [`brave-export-key.ps1`](brave-export-key.ps1) -- the wrapper to run. It temporarily copies
  `python.exe` into Brave's install folder (the service's *path validation* only accepts
  processes that live there), runs the extractor and removes the copy.
- [`brave-export-key.py`](brave-export-key.py) -- the actual extractor (only `ctypes` +
  `comtypes`, no native dependency). You normally do not run it by hand: the wrapper invokes it.

## Prerequisites

- **Python 3** with `comtypes`:
  ```
  py -m pip install comtypes
  ```
- **Brave fully closed** (no `brave.exe` process).
- Be logged in as the Windows user who owns the Brave profile to migrate.

## Procedure

1. Open **PowerShell as administrator** (Brave is in `Program Files`, needed to copy
   `python.exe` there), while staying logged in as your user.
2. Move into this `windows\` folder and run:
   ```
   powershell -ExecutionPolicy Bypass -File brave-export-key.ps1
   ```
   To save the keys elsewhere: `... -File brave-export-key.ps1 -OutDir D:\migration`.
3. You get two files:
   - `brave_appbound_key.hex` -- App-Bound key (**v20** secrets: current cookies and passwords).
   - `brave_dpapi_key.hex` -- DPAPI key (**v10** secrets, usually old data). Best-effort:
     if it is not produced, migration still works as long as the secrets are v20.

## Then, on Linux

Copy the two `.hex` files where Fedora can read them (the Windows partition itself is fine: in
dual boot you mount it from Fedora). You do not need to copy the profile: the Linux script reads
Brave's `User Data` folder directly from the mounted Windows partition. Continue on Linux with the migrator: see the project README.
