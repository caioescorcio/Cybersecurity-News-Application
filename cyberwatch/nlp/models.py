"""Download and storage of the offline translation models.

These are the models of the Argos Translate project (OPUS-MT, CC-BY 4.0), run
directly with their engine, CTranslate2. The ``argostranslate`` package itself
is not used: it needs PyTorch, spaCy and Stanza, hundreds of megabytes (several
gigabytes on Linux) that only serve to split text into sentences.
"""

from __future__ import annotations

import hashlib
import logging
import shutil
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from cyberwatch.core.http import HttpFetcher

log = logging.getLogger(__name__)

#: Called with the bytes downloaded so far and the total.
DownloadProgress = Callable[[int, int], None]


class ModelError(Exception):
    """A model cannot be installed. The message is meant for the user."""


@dataclass(frozen=True, slots=True)
class ModelInfo:
    """A model that translates ``language`` into English."""

    language: str
    version: str
    size: int
    #: Checked after the download, so a tampered or truncated file is refused.
    sha256: str

    @property
    def name(self) -> str:
        return f"{self.language}_en-{self.version.replace('.', '_')}"

    @property
    def url(self) -> str:
        return f"https://argos-net.com/v1/translate-{self.name}.argosmodel"


MODELS = {
    m.language: m
    for m in (
        ModelInfo(
            "fr", "1.9", 66_585_033,
            "3b3052fee6bb1e8e8e632a26a723eb2a2c7710dfe73ba61ffd9b83e85d4f14c1",
        ),
        ModelInfo(
            "de", "1.3", 150_512_831,
            "becc2b0011f8249fcb89be9ecb75ba0d876b1fab93c28ee6ff0420936897d637",
        ),
        ModelInfo(
            "zh", "1.9", 74_481_402,
            "62e7af5a3a48b530e47b7b3e5c78c2de79073ecd815750d2bf3ab35b4a67da2d",
        ),
    )
}  # fmt: skip


class ModelStore:
    """The models installed in a folder."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def path(self, language: str) -> Path | None:
        """Folder of an installed model, or ``None``."""
        info = MODELS.get(language)
        path = self._folder / info.name if info else None
        return path if path and path.is_dir() else None

    def missing(self) -> list[ModelInfo]:
        return [info for info in MODELS.values() if self.path(info.language) is None]

    async def install(
        self, http: HttpFetcher, info: ModelInfo, on_progress: DownloadProgress | None = None
    ) -> None:
        """Download, verify and unpack a model. Leaves nothing behind on failure."""
        self._folder.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self._folder, prefix=".download-") as temporary:
            archive = Path(temporary) / "model.zip"
            await http.download(info.url, archive, max_bytes=info.size, on_progress=on_progress)
            with archive.open("rb") as file:
                digest = hashlib.file_digest(file, "sha256").hexdigest()
            if digest != info.sha256:
                raise ModelError(f"{info.name}: the downloaded file is not the expected one")
            unpacked = Path(temporary) / info.name
            _unpack(archive, unpacked)
            # Renamed last: a folder with the final name is always complete.
            target = self._folder / info.name
            if not target.exists():
                unpacked.rename(target)
        log.info("Installed translation model %s", info.name)

    def remove(self) -> None:
        """Delete every model, including older versions."""
        if self._folder.is_dir():
            shutil.rmtree(self._folder)


def _unpack(archive: Path, target: Path) -> None:
    """Extract the only files needed: ``model/*`` and ``sentencepiece.model``."""
    (target / "model").mkdir(parents=True)
    with zipfile.ZipFile(archive) as bundle:
        for entry in bundle.infolist():
            parts = PurePosixPath(entry.filename).parts[1:]
            if entry.is_dir() or not (
                parts == ("sentencepiece.model",) or (len(parts) == 2 and parts[0] == "model")
            ):
                continue
            if ".." in parts or any(set(p) & set('\\:') for p in parts):
                raise ModelError(f"unexpected path in the model archive: {entry.filename}")
            with bundle.open(entry) as source, (target.joinpath(*parts)).open("wb") as output:
                shutil.copyfileobj(source, output)
    if not (target / "sentencepiece.model").is_file():
        raise ModelError("the model archive is incomplete")
