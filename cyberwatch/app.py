"""Starts the graphical interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from importlib import resources

from PySide6.QtCore import QTimer
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

from cyberwatch import __version__
from cyberwatch.core import paths
from cyberwatch.core.config import load_sources
from cyberwatch.core.logging_setup import setup_logging
from cyberwatch.core.models import SourceConfig
from cyberwatch.core.rules import load_rules
from cyberwatch.nlp.models import ModelStore
from cyberwatch.nlp.translate import ArgosTranslator
from cyberwatch.platform_utils import MINIMIZED_FLAG, prepare_process
from cyberwatch.ui.main_window import MainWindow
from cyberwatch.ui.single_instance import SingleInstance
from cyberwatch.ui.tray import Tray


def create_window(sources: Sequence[SourceConfig]) -> MainWindow:
    rules, _ = load_rules(paths.config_dir())  # Problems are in the log.
    translator = ArgosTranslator(ModelStore(paths.models_dir()), rules.glossary)
    return MainWindow(paths.database_path(), sources, rules, translator)


def run(sources: Sequence[SourceConfig], *, minimized: bool = False) -> int:
    """Show the window and fetch in the background. Returns the exit code."""
    prepare_process()
    app = QApplication(sys.argv[:1])
    app.setApplicationName("CyberWatch")
    app.setApplicationVersion(__version__)
    app.setDesktopFileName("cyberwatch")  # Linux finds the icon by this name.
    app.setStyle("Fusion")  # The same everywhere, and it follows our colours.
    app.setQuitOnLastWindowClosed(False)  # The window decides, see its closeEvent.
    instance = SingleInstance(paths.database_path())
    if not instance.claim():
        return 0
    picture = QPixmap()
    picture.loadFromData(
        resources.files("cyberwatch.ui").joinpath("icon.svg").read_bytes(), "SVG"
    )
    icon = QIcon(picture)
    app.setWindowIcon(icon)

    window = create_window(sources)
    instance.started_again.connect(window.bring_up)
    app.aboutToQuit.connect(window.shut_down)  # Also when the computer shuts down.
    has_tray = QSystemTrayIcon.isSystemTrayAvailable()
    if has_tray:
        tray = Tray(icon, paused=window.refresh_paused, parent=window)
        window.use_tray(tray)
        tray.show()
    if not (minimized and has_tray):
        window.show()
    QTimer.singleShot(0, window.refresh_due)
    return app.exec()


def main() -> int:
    """Entry point without a console, for shortcuts."""
    parser = argparse.ArgumentParser(prog="cyberwatch-gui")
    parser.add_argument(MINIMIZED_FLAG, action="store_true", help="start next to the clock")
    arguments = parser.parse_args()
    setup_logging(paths.log_dir())
    sources, _ = load_sources(paths.user_sources_path())
    return run(sources, minimized=arguments.minimized)


if __name__ == "__main__":
    sys.exit(main())
