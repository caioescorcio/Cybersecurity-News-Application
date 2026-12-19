"""PyInstaller recipe: one folder with two programs that share everything.

``CyberWatch`` is the window and ``cyberwatch-cli`` the command line. Use
``build.ps1`` on Windows and ``build.sh`` on Linux, which also draw the icon.
"""

import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

ROOT = Path(SPECPATH).parent
ICON = ROOT / "build" / "icons" / "cyberwatch.ico"
sys.path.insert(0, str(ROOT))

from cyberwatch import __version__  # noqa: E402

# Files read while running, which PyInstaller cannot find by following imports.
datas = [
    *collect_data_files("cyberwatch"),
    *collect_data_files("sumy", includes=["data/stopwords/*"]),
    *collect_data_files("trafilatura"),
]
# Pulled in by libraries for features that are not used here.
excludes = ["tkinter", "matplotlib", "pytest", "IPython", "pygments", "setuptools", "torch"]


def version_resource(name, description):
    """What Windows shows in the properties of the program."""
    if sys.platform != "win32":
        return None
    from PyInstaller.utils.win32 import versioninfo as vi

    numbers = (*map(int, __version__.split(".")), 0)
    texts = {
        "ProductName": "CyberWatch",
        "FileDescription": description,
        "FileVersion": __version__,
        "ProductVersion": __version__,
        "OriginalFilename": f"{name}.exe",
    }
    strings = [vi.StringStruct(key, value) for key, value in texts.items()]
    return vi.VSVersionInfo(
        ffi=vi.FixedFileInfo(filevers=numbers, prodvers=numbers),
        kids=[
            vi.StringFileInfo([vi.StringTable("040904B0", strings)]),
            vi.VarFileInfo([vi.VarStruct("Translation", [1033, 1200])]),
        ],
    )


def program(script, name, description, console):
    analysis = Analysis(
        [str(ROOT / "cyberwatch" / script)],
        pathex=[str(ROOT)],
        datas=datas,
        excludes=excludes,
    )
    exe = EXE(
        PYZ(analysis.pure),
        analysis.scripts,
        exclude_binaries=True,
        name=name,
        console=console,
        icon=str(ICON) if sys.platform == "win32" else None,
        version=version_resource(name, description),
        upx=False,  # Compressed programs are often mistaken for malware.
    )
    return exe, analysis.binaries, analysis.datas


COLLECT(
    *program("app.py", "CyberWatch", "CyberWatch", False),
    *program("__main__.py", "cyberwatch-cli", "CyberWatch command line", True),
    name="CyberWatch",
    upx=False,
)
