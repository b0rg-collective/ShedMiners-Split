#!/bin/bash
# Builds ShedMinersSplit.exe (PyInstaller, one-folder) with Wine + Windows Python.
# Output: pyi-work/dist/ShedMinersSplit
#
# Prerequisites (not in this repo):
#   - Wine, and usually xvfb-run (or a real display)
#   - Windows Python 3.12 in the Wine prefix, with the PyInstaller package
#   - To build the installer afterwards: Inno Setup 6 in the same prefix
#
# Example prefix setup (once):
#   export WINEPREFIX="$PWD/tools/wineprefix"
#   wine <python-3.12-amd64.exe>
#   wine "C:\Python312\python.exe" -m pip install pyinstaller
#   wine <innosetup.exe>
#
# Then:  ./build-exe.sh
# Then:  (cd installer && wine "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" shedminers-split.iss /DAppVer=1.2.0)
# Output installer: installer/out/ShedMiners-Split-Setup.exe
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
export WINEPREFIX="${WINEPREFIX:-$ROOT/tools/wineprefix}"
export WINEDEBUG=-all

if [[ ! -d "$WINEPREFIX" ]]; then
  echo "Wine prefix not found: $WINEPREFIX" >&2
  echo "Set WINEPREFIX or create tools/wineprefix as described at the top of this script." >&2
  exit 1
fi

WORKDIR="$ROOT/pyi-work"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
cp "$ROOT/src/"{splitproxy.py,dashboard.html,login.html,setup.html,logo.png} "$WORKDIR/"
cp "$ROOT/installer/shedminers.ico" "$WORKDIR/"
cp "$ROOT/ShedMinersSplit.spec" "$WORKDIR/"
cd "$WORKDIR"

if command -v xvfb-run >/dev/null 2>&1; then
  xvfb-run -a wine 'C:\Python312\python.exe' -m PyInstaller --noconfirm ShedMinersSplit.spec
else
  wine 'C:\Python312\python.exe' -m PyInstaller --noconfirm ShedMinersSplit.spec
fi

echo "Built:"
ls dist/ShedMinersSplit | head
