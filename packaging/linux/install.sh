#!/bin/sh
# Installs CyberWatch for the current user, without root.
#
#     ./install.sh             install or update
#     ./install.sh --remove    remove the program, but not your stories and settings
set -eu
here=$(cd "$(dirname "$0")" && pwd)
share="${XDG_DATA_HOME:-$HOME/.local/share}"
program="$HOME/.local/opt/cyberwatch"
icon="$share/icons/hicolor/256x256/apps/cyberwatch.png"
entry="$share/applications/cyberwatch.desktop"
command="$HOME/.local/bin/cyberwatch-cli"

if [ "${1:-}" = "--remove" ]; then
    rm -rf "$program"
    rm -f "$icon" "$entry" "$command" "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/cyberwatch.desktop"
    echo "CyberWatch was removed."
    exit 0
fi
if [ "$here" = "$program" ]; then
    echo "Run this from the extracted folder, not from the installed copy." >&2
    exit 1
fi

mkdir -p "$(dirname "$program")" "$(dirname "$icon")" "$(dirname "$entry")" "$(dirname "$command")"
rm -rf "$program"
cp -R "$here" "$program"
cp "$here/cyberwatch.png" "$icon"
sed "s|@FOLDER@|$program|" "$here/cyberwatch.desktop" > "$entry"
ln -sf "$program/cyberwatch-cli" "$command"
echo "Installed. CyberWatch is in the menu, and 'cyberwatch-cli' works in a terminal"
echo "if ~/.local/bin is in your PATH."
