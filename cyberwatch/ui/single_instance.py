"""Opening CyberWatch again shows the window that is already running."""

from __future__ import annotations

import hashlib
from pathlib import Path

from PySide6.QtCore import QObject, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket

_TIMEOUT_MS = 1000


class SingleInstance(QObject):
    """One instance for each database."""

    #: Somebody tried to start the program again.
    started_again = Signal()

    def __init__(self, database: Path, parent: QObject | None = None) -> None:
        super().__init__(parent)
        digest = hashlib.sha256(str(database.resolve()).encode()).hexdigest()[:16]
        self._name = f"cyberwatch-{digest}"
        self._server = QLocalServer(self)
        self._server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self._server.newConnection.connect(self._on_connection)

    def claim(self) -> bool:
        """Become the only instance. False if there is one, which has been told."""
        socket = QLocalSocket()
        socket.connectToServer(self._name)
        if socket.waitForConnected(_TIMEOUT_MS):
            socket.disconnectFromServer()
            return False
        # Left behind by a crash, on Linux.
        QLocalServer.removeServer(self._name)
        self._server.listen(self._name)
        return True

    def _on_connection(self) -> None:
        while socket := self._server.nextPendingConnection():
            socket.deleteLater()
            self.started_again.emit()
