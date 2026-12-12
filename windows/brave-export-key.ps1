# Extracts Brave's encryption keys on Windows by running brave-export-key.py
# INSIDE Brave's install folder (the elevation service's path validation only
# accepts processes that live there). It copies python.exe into Brave's folder,
# runs it with PYTHONHOME pointed at your Python installation, then removes it.
#
# Prerequisites:
#   - Python 3 with comtypes:  py -m pip install comtypes
#   - Brave installed and CLOSED
#   - PowerShell AS ADMINISTRATOR (Brave lives in "Program Files"): right-click
#     PowerShell -> "Run as administrator", while staying logged in as YOUR user.
#
# Usage (from this windows\ folder):
#   powershell -ExecutionPolicy Bypass -File brave-export-key.ps1
# Optional, to choose where to save the .hex files:
#   powershell -ExecutionPolicy Bypass -File brave-export-key.ps1 -OutDir D:\migration
#
# Produces brave_appbound_key.hex (v20) and, if possible, brave_dpapi_key.hex (v10).
# Copy them to Linux and run the brave-win2linux migrator (see the project README).
param([string]$OutDir = $PSScriptRoot)
$ErrorActionPreference = "Stop"

# 1. Brave's "Application" folder (system-wide or per-user).
$cands = @(
  (Join-Path $env:ProgramFiles        "BraveSoftware\Brave-Browser\Application"),
  (Join-Path ${env:ProgramFiles(x86)} "BraveSoftware\Brave-Browser\Application"),
  (Join-Path $env:LOCALAPPDATA        "BraveSoftware\Brave-Browser\Application")
)
$app = $cands | Where-Object { Test-Path (Join-Path $_ "brave.exe") } | Select-Object -First 1
if (-not $app) { throw "Brave not found in the known paths. Install Brave or adjust the script." }

# 2. Python (prefer python.exe on the PATH, otherwise the py launcher).
$pyexe = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
if (-not $pyexe) {
  $py = (Get-Command py.exe -ErrorAction SilentlyContinue).Source
  if ($py) { $pyexe = (& $py -c "import sys; print(sys.executable)") }
}
if (-not $pyexe) { throw "Python 3 not found. Install it and: py -m pip install comtypes" }
$pyhome = Split-Path $pyexe -Parent

& $pyexe -c "import comtypes" 2>$null
if ($LASTEXITCODE -ne 0) { throw "comtypes is missing in your Python installation: py -m pip install comtypes" }

# 3. Copy python.exe into Brave's folder (required by the path validation).
$dst = Join-Path $app "python.exe"
try { Copy-Item $pyexe $dst -Force }
catch { throw "Cannot write into '$app'. Restart PowerShell AS ADMINISTRATOR. ($($_.Exception.Message))" }

# 4. Run the extractor with the stdlib/site-packages of your Python installation.
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null  # create the output folder
$script = Join-Path $PSScriptRoot "brave-export-key.py"
$outab  = Join-Path $OutDir "brave_appbound_key.hex"
$outdp  = Join-Path $OutDir "brave_dpapi_key.hex"
$env:PYTHONHOME = $pyhome
$env:PATH       = "$pyhome;$env:PATH"
try {
  & $dst $script $outab $outdp
  if ($LASTEXITCODE -ne 0) { throw "extraction failed (code $LASTEXITCODE)" }
}
finally {
  Remove-Item $dst -Force -ErrorAction SilentlyContinue  # always remove python.exe from Brave
}

Write-Host ""
Write-Host "Done. Keys in: $OutDir"
Write-Host "Copy the .hex files to Linux (even onto the Windows partition itself is fine) and"
Write-Host "then run the brave-win2linux migrator on Linux (python3 -m brave_migrate)."
