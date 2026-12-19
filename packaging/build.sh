#!/bin/sh
# Builds CyberWatch for Linux: dist/CyberWatch and the same in a .tar.gz with an
# installer for the current user. Build on the oldest distribution you want to
# support, because the result needs the same or a newer glibc.
#
#     sh packaging/build.sh        (PYTHON=/path/to/python to choose another)
set -eu
cd "$(dirname "$0")/.."
if [ -z "${PYTHON:-}" ]; then
    PYTHON=python3
    [ -x .venv/bin/python ] && PYTHON=.venv/bin/python
fi

"$PYTHON" packaging/make_icon.py build/icons
"$PYTHON" -m PyInstaller packaging/cyberwatch.spec --noconfirm --clean \
    --log-level WARN --distpath dist --workpath build/pyinstaller
cp packaging/linux/install.sh packaging/linux/cyberwatch.desktop \
    build/icons/cyberwatch.png dist/CyberWatch/
chmod +x dist/CyberWatch/install.sh

version=$("$PYTHON" -c 'import cyberwatch; print(cyberwatch.__version__)')
archive="dist/CyberWatch-$version-linux-$(uname -m).tar.gz"
tar -czf "$archive" -C dist CyberWatch
echo "Ready: dist/CyberWatch/CyberWatch and $archive"
