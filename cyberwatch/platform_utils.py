"""Everything that differs between operating systems. The only place for it."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

log = logging.getLogger(__name__)

#: Starts in the tray, without showing the window.
MINIMIZED_FLAG = "--minimized"
_APP_ID = "CyberWatch"
_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def launch_command(*arguments: str) -> list[str]:
    """How to start this same program without a console."""
    if getattr(sys, "frozen", False):  # Packaged with PyInstaller.
        # Not sys.executable: the command line can open the window too.
        program = Path(sys.executable)
        return [str(program.with_name(f"CyberWatch{program.suffix}")), *arguments]
    executable = Path(sys.executable)
    windowed = executable.with_name("pythonw.exe")
    if sys.platform == "win32" and windowed.is_file():
        executable = windowed
    return [str(executable), "-m", "cyberwatch.app", *arguments]


def prepare_process() -> None:
    """Call before the first window is created."""
    if sys.platform == "win32":
        import ctypes

        # Otherwise the taskbar groups the window with Python and shows its icon.
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(_APP_ID)
        except OSError:
            log.info("The taskbar identity could not be set", exc_info=True)
    elif getattr(sys, "frozen", False):
        # Our own libraries are only for us, not for the browser that opens a link.
        original = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
        os.environ.pop("LD_LIBRARY_PATH", None)
        if original is not None:
            os.environ["LD_LIBRARY_PATH"] = original


def starts_at_login() -> bool:
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
                winreg.QueryValueEx(key, _APP_ID)
                return True
        except FileNotFoundError:
            return False
    return _desktop_file().is_file()


def set_start_at_login(enabled: bool) -> None:
    """Only for the current user. Raises ``OSError`` if it is not possible."""
    command = launch_command(MINIMIZED_FLAG)
    if sys.platform == "win32":
        import winreg

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
            if enabled:
                value = subprocess.list2cmdline(command)
                winreg.SetValueEx(key, _APP_ID, 0, winreg.REG_SZ, value)
            else:
                try:
                    winreg.DeleteValue(key, _APP_ID)
                except FileNotFoundError:
                    pass
        return
    path = _desktop_file()
    if enabled:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_desktop_entry(command), "utf-8")
    else:
        path.unlink(missing_ok=True)


def _desktop_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "autostart" / "cyberwatch.desktop"


def _desktop_entry(command: list[str]) -> str:
    """See the Desktop Entry Specification for the quoting rules."""
    quoted = []
    for argument in command:
        for character in '\\"`$':
            argument = argument.replace(character, "\\" + character)
        quoted.append('"' + argument.replace("\\", "\\\\").replace("%", "%%") + '"')
    return (
        "[Desktop Entry]\nType=Application\nName=CyberWatch\n"
        f"Exec={' '.join(quoted)}\nTerminal=false\n"
    )
