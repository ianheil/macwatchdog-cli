#!/usr/bin/env bash
# Build a self-contained macwatchdog CLI (PyInstaller onedir) for embedding in
# the macOS app bundle. Output: dist/macwatchdog/ (directory with macwatchdog
# executable + _internal/). Run tests first; abort on failure.
set -euo pipefail
cd "$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PY="${PYTHON:-python3}"
VENV=".venv-build"
if [ ! -x "$VENV/bin/python" ]; then
    "$PY" -m venv "$VENV"
fi
"$VENV/bin/pip" install --quiet --upgrade pip
# requirements-build.lock pins every transitive build dependency so release
# binaries are built from known versions. Regenerate deliberately with:
#   .venv-build/bin/pip freeze --exclude-editable > requirements-build.lock
"$VENV/bin/pip" install --quiet -e '.[dev]' pyinstaller -c requirements-build.lock

"$VENV/bin/pytest" -q
rm -rf build/pyinstaller dist/macwatchdog
"$VENV/bin/pyinstaller" --clean --noconfirm --workpath build/pyinstaller --distpath dist macwatchdog.spec

echo
echo "Built: dist/macwatchdog/macwatchdog ($(du -sh dist/macwatchdog | cut -f1))"
dist/macwatchdog/macwatchdog --version
