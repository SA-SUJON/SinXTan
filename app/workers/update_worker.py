"""Background workers for checking and downloading app updates."""

from __future__ import annotations

from PySide6.QtCore import QThread, Signal

from app.updater import (
    ReleaseAsset,
    ReleaseInfo,
    UpdateDownloadCancelled,
    download_release_asset,
    fetch_latest_release,
)


class UpdateCheckThread(QThread):
    """Fetch the latest public release without blocking the desktop interface."""

    release_ready = Signal(object)
    failed = Signal(str)

    def run(self) -> None:
        try:
            self.release_ready.emit(fetch_latest_release())
        except Exception as error:
            self.failed.emit(str(error))


class UpdateDownloadThread(QThread):
    """Download and verify a release executable in the background."""

    progress_changed = Signal(int)
    downloaded = Signal(object)
    failed = Signal(str)

    def __init__(self, asset: ReleaseAsset, parent=None) -> None:
        super().__init__(parent)
        self._asset = asset

    def run(self) -> None:
        try:
            path = download_release_asset(
                self._asset,
                self.progress_changed.emit,
                self.isInterruptionRequested,
            )
            self.downloaded.emit(path)
        except UpdateDownloadCancelled:
            self.failed.emit("Update download was cancelled.")
        except Exception as error:
            self.failed.emit(str(error))
