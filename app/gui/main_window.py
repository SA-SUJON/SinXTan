"""Main application shell and persistent navigation for SinXTan."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QSettings, QTimer, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressDialog,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
    QGraphicsOpacityEffect,
)

from app.gui.dashboard import DashboardPage
from app.gui.developer_info import DeveloperInfoPage
from app.gui.encrypt_page import EncryptPage
from app.gui.extract_page import ExtractPage
from app.gui.security_center import SecurityCenterPage
from app.gui.settings_page import SettingsPage
from app.gui.theme import apply_theme
from app.updater import ReleaseInfo, is_newer_version
from app.utils.update_installer import launch_update_installer, stage_update_next_to_app
from app.version import APP_VERSION, GITHUB_RELEASES_URL
from app.workers.update_worker import UpdateCheckThread, UpdateDownloadThread


class MainWindow(QMainWindow):
    """Primary window with a stable sidebar and animated workspace pages."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("SinXTan")
        self.resize(1220, 820)
        self.setMinimumSize(1000, 680)

        self._navigation_buttons: dict[str, QPushButton] = {}
        self._update_check_thread: UpdateCheckThread | None = None
        self._update_download_thread: UpdateDownloadThread | None = None
        self._update_check_manual = False
        self._close_after_update_check = False
        self._close_after_download_cancel = False
        self._download_error: str | None = None
        self._downloaded_update: Path | None = None
        self._download_expected_sha256: str | None = None
        self._pending_update_install: Path | None = None
        self._setup_ui()
        app = QApplication.instance()
        if app is not None:
            apply_theme(app)

        self._update_check_timer = QTimer(self)
        self._update_check_timer.setInterval(6 * 60 * 60 * 1000)
        self._update_check_timer.timeout.connect(self._start_automatic_update_check)
        self._update_check_timer.start()
        QTimer.singleShot(1500, self._start_automatic_update_check)

    def _setup_ui(self) -> None:
        root = QWidget(self)
        root.setObjectName("appSurface")
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QFrame(root)
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(224)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(18, 23, 18, 18)
        sidebar_layout.setSpacing(0)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(11)
        brand_mark = QFrame()
        brand_mark.setObjectName("brandMark")
        brand_mark.setFixedSize(40, 40)
        mark_layout = QVBoxLayout(brand_mark)
        mark_layout.setContentsMargins(0, 0, 0, 0)
        mark = QLabel("ST")
        mark.setObjectName("brandMarkText")
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark_layout.addWidget(mark)
        brand_row.addWidget(brand_mark)

        brand_copy = QVBoxLayout()
        brand_copy.setSpacing(1)
        brand_name = QLabel("SinXTan")
        brand_name.setObjectName("brandName")
        brand_copy.addWidget(brand_name)
        brand_subtitle = QLabel("PRIVATE FILE WORKSPACE")
        brand_subtitle.setObjectName("brandSubtitle")
        brand_copy.addWidget(brand_subtitle)
        brand_row.addLayout(brand_copy)
        brand_row.addStretch()
        sidebar_layout.addLayout(brand_row)

        sidebar_layout.addSpacing(27)
        sidebar_layout.addWidget(self._section_label("WORKSPACE"))
        sidebar_layout.addSpacing(9)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        self._add_nav_button(sidebar_layout, "home", "⌂", "Overview")
        self._add_nav_button(sidebar_layout, "encrypt", "↗", "Encrypt & hide")
        self._add_nav_button(sidebar_layout, "extract", "↙", "Extract & recover")

        sidebar_layout.addSpacing(22)
        sidebar_layout.addWidget(self._section_label("PREFERENCES"))
        sidebar_layout.addSpacing(9)
        self._add_nav_button(sidebar_layout, "security", "◇", "Security center")
        self._add_nav_button(sidebar_layout, "settings", "⚙", "Settings")

        sidebar_layout.addSpacing(22)
        sidebar_layout.addWidget(self._section_label("ABOUT"))
        sidebar_layout.addSpacing(9)
        self._add_nav_button(sidebar_layout, "developer", "ⓘ", "Developer info")

        sidebar_layout.addStretch(1)

        note = QFrame()
        note.setObjectName("sidebarNote")
        note_layout = QVBoxLayout(note)
        note_layout.setContentsMargins(12, 12, 12, 12)
        note_layout.setSpacing(4)
        note_title = QLabel("Lossless carriers")
        note_title.setObjectName("sidebarNoteTitle")
        note_layout.addWidget(note_title)
        note_text = QLabel("PNG  ·  BMP  ·  TIFF")
        note_text.setObjectName("sidebarNoteText")
        note_layout.addWidget(note_text)
        sidebar_layout.addWidget(note)

        root_layout.addWidget(sidebar)

        self.stack = QStackedWidget(root)
        self.stack.setObjectName("pageStack")
        self.dashboard_page = DashboardPage()
        self.encrypt_page = EncryptPage()
        self.extract_page = ExtractPage()
        self.security_page = SecurityCenterPage()
        self.settings_page = SettingsPage()
        self.developer_page = DeveloperInfoPage()

        self.stack.addWidget(self.dashboard_page)
        self.stack.addWidget(self.encrypt_page)
        self.stack.addWidget(self.extract_page)
        self.stack.addWidget(self.security_page)
        self.stack.addWidget(self.settings_page)
        self.stack.addWidget(self.developer_page)

        self.dashboard_page.navigate_to.connect(self._navigate_to)
        self.developer_page.check_for_updates_requested.connect(
            lambda: self._start_update_check(manual=True)
        )
        self.encrypt_page.operation_completed.connect(
            lambda path: self.dashboard_page.add_recent_operation(
                f"Encrypted and concealed in: {path}", "Success"
            )
        )
        self.extract_page.operation_completed.connect(
            lambda files: self.dashboard_page.add_recent_operation(
                f"Extracted {len(files)} file(s)", "Success"
            )
        )

        self._stack_opacity = QGraphicsOpacityEffect(self.stack)
        self._stack_opacity.setOpacity(1.0)
        self.stack.setGraphicsEffect(self._stack_opacity)
        self._page_animation = QPropertyAnimation(self._stack_opacity, b"opacity", self)
        self._page_animation.setDuration(180)
        self._page_animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        root_layout.addWidget(self.stack, 1)
        self.setCentralWidget(root)

        self._navigation_buttons["home"].setChecked(True)

        self.status_bar = QStatusBar()
        self.status_bar.showMessage("Ready  ·  AES-256-GCM  ·  Argon2id")
        self.setStatusBar(self.status_bar)

    @staticmethod
    def _section_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("sidebarSection")
        return label

    def _add_nav_button(
        self,
        layout: QVBoxLayout,
        route: str,
        icon: str,
        label: str,
    ) -> None:
        button = QPushButton(f"{icon}     {label}")
        button.setObjectName("navItem")
        button.setCheckable(True)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._nav_group.addButton(button)
        button.clicked.connect(lambda _checked=False, page=route: self._navigate_to(page))
        self._navigation_buttons[route] = button
        layout.addWidget(button)
        layout.addSpacing(3)

    def _navigate_to(self, page_name: str) -> None:
        mapping = {
            "home": 0,
            "dashboard": 0,
            "encrypt": 1,
            "extract": 2,
            "security": 3,
            "settings": 4,
            "developer": 5,
        }
        page_index = mapping.get(page_name, 0)
        route = page_name if page_name in self._navigation_buttons else "home"
        if self.stack.currentIndex() == page_index:
            self._navigation_buttons[route].setChecked(True)
            return

        self._navigation_buttons[route].setChecked(True)
        self.stack.setCurrentIndex(page_index)
        self._page_animation.stop()
        self._stack_opacity.setOpacity(0.72)
        self._page_animation.setStartValue(0.72)
        self._page_animation.setEndValue(1.0)
        self._page_animation.start()

    def _start_automatic_update_check(self) -> None:
        self._start_update_check(manual=False)

    def _start_update_check(self, manual: bool) -> None:
        """Check GitHub releases on a worker thread and optionally report status."""
        current_thread = self._update_check_thread
        if current_thread is not None and current_thread.isRunning():
            self._update_check_manual = self._update_check_manual or manual
            if manual:
                self.developer_page.set_update_status("Checking GitHub for updates…", checking=True)
            return

        self._update_check_manual = manual
        if manual:
            self.developer_page.set_update_status("Checking GitHub for updates…", checking=True)

        worker = UpdateCheckThread(self)
        worker.release_ready.connect(self._on_release_checked)
        worker.failed.connect(self._on_release_check_failed)
        worker.finished.connect(self._on_update_check_finished)
        self._update_check_thread = worker
        worker.start()

    def _on_update_check_finished(self) -> None:
        if self.sender() == self._update_check_thread:
            self._update_check_thread = None
        if self._close_after_update_check and self._update_check_thread is None:
            self._close_after_update_check = False
            QTimer.singleShot(0, self.close)

    def _on_release_checked(self, release: ReleaseInfo) -> None:
        if self._close_after_update_check:
            return
        manual_check = self._update_check_manual
        self._update_check_manual = False

        update_available = is_newer_version(release.version, APP_VERSION)

        if not update_available:
            self.developer_page.set_update_status(f"You’re up to date on v{APP_VERSION}.")
            if manual_check:
                QMessageBox.information(
                    self,
                    "No Update Available",
                    f"You already have the latest SinXTan version (v{APP_VERSION}).",
                )
            return

        self.developer_page.set_update_status(f"SinXTan v{release.version} is available.")
        dismissed_version = self._update_settings().value("updates/dismissed_version", "")
        if manual_check or dismissed_version != release.version:
            self._show_update_prompt(release)

    def _on_release_check_failed(self, message: str) -> None:
        manual_check = self._update_check_manual
        self._update_check_manual = False
        self.developer_page.set_update_status("Couldn’t check GitHub for updates. Try again later.")
        if manual_check and not self._close_after_update_check:
            QMessageBox.warning(self, "Update Check Failed", message)

    def _show_update_prompt(self, release: ReleaseInfo) -> None:
        asset = release.asset
        can_install = (
            os.name == "nt"
            and getattr(sys, "frozen", False)
            and asset is not None
            and asset.sha256 is not None
        )

        notes = release.notes.strip()
        if len(notes) > 1200:
            notes = notes[:1197].rstrip() + "…"
        if not notes:
            notes = "Open the GitHub release to read its notes."

        dialog = QMessageBox(self)
        dialog.setWindowTitle("SinXTan update available")
        dialog.setIcon(QMessageBox.Icon.Information)
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setText(f"{release.name} is ready to download.")
        dialog.setInformativeText(
            f"You’re running v{APP_VERSION}.\n\n{notes}"
        )

        if can_install:
            update_button = dialog.addButton(
                "Download and restart", QMessageBox.ButtonRole.AcceptRole
            )
        else:
            update_button = dialog.addButton(
                "Open GitHub release", QMessageBox.ButtonRole.AcceptRole
            )
        later_button = dialog.addButton("Later", QMessageBox.ButtonRole.RejectRole)
        dialog.setDefaultButton(later_button)
        dialog.exec()

        settings = self._update_settings()
        if dialog.clickedButton() == update_button:
            if can_install and asset is not None:
                self._start_update_download(release)
            else:
                QDesktopServices.openUrl(QUrl(release.page_url))
                settings.setValue("updates/dismissed_version", release.version)
        else:
            settings.setValue("updates/dismissed_version", release.version)

    def _start_update_download(self, release: ReleaseInfo) -> None:
        asset = release.asset
        if asset is None or asset.sha256 is None:
            QMessageBox.warning(
                self,
                "Update Not Ready",
                "This GitHub release does not have a Windows file with a published SHA-256 digest.",
            )
            QDesktopServices.openUrl(QUrl(release.page_url))
            return

        self._download_error = None
        self._downloaded_update = None
        self._download_expected_sha256 = asset.sha256
        progress = QProgressDialog(
            f"Downloading SinXTan v{release.version}…",
            "Cancel",
            0,
            100,
            self,
        )
        progress.setWindowTitle("SinXTan update")
        progress.setWindowModality(Qt.WindowModality.WindowModal)
        progress.setMinimumDuration(0)
        progress.setAutoClose(False)
        progress.setAutoReset(False)
        progress.setValue(0)
        self._download_progress = progress

        worker = UpdateDownloadThread(asset, self)
        worker.progress_changed.connect(progress.setValue)
        worker.downloaded.connect(self._on_update_downloaded)
        worker.failed.connect(self._on_update_download_failed)
        worker.finished.connect(self._on_update_download_finished)
        progress.canceled.connect(worker.requestInterruption)
        self._update_download_thread = worker
        self.developer_page.set_update_status(
            f"Downloading and verifying v{release.version}…"
        )
        worker.start()
        progress.show()

    def _on_update_downloaded(self, path: Path) -> None:
        self._downloaded_update = Path(path)

    def _on_update_download_failed(self, message: str) -> None:
        self._download_error = message

    def _on_update_download_finished(self) -> None:
        if self.sender() != self._update_download_thread:
            return
        self._update_download_thread = None
        close_after_cancel = self._close_after_download_cancel
        self._close_after_download_cancel = False
        progress = getattr(self, "_download_progress", None)
        if progress is not None:
            progress.close()
            self._download_progress = None

        if self._download_error is not None:
            if "cancelled" in self._download_error.casefold():
                self.developer_page.set_update_status("Update download cancelled.")
            else:
                self.developer_page.set_update_status("The update could not be downloaded.")
                if not close_after_cancel:
                    QMessageBox.warning(self, "Update Download Failed", self._download_error)
            self._download_error = None
            if close_after_cancel:
                QTimer.singleShot(0, self.close)
            return

        staged_file = self._downloaded_update
        self._downloaded_update = None
        if close_after_cancel:
            if staged_file is not None:
                staged_file.unlink(missing_ok=True)
            QTimer.singleShot(0, self.close)
            return
        if staged_file is None:
            return

        try:
            if self._download_expected_sha256 is None:
                raise RuntimeError("The GitHub release has no SHA-256 digest to verify.")
            prepared_update = stage_update_next_to_app(
                staged_file,
                self._download_expected_sha256,
            )
        except RuntimeError as error:
            staged_file.unlink(missing_ok=True)
            self.developer_page.set_update_status(
                "The update is verified, but Windows cannot replace the app in this folder."
            )
            reply = QMessageBox.warning(
                self,
                "Automatic Update Unavailable",
                f"{error}\n\nOpen the GitHub releases page to download the update manually?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply == QMessageBox.StandardButton.Yes:
                QDesktopServices.openUrl(QUrl(GITHUB_RELEASES_URL))
            return

        self._pending_update_install = prepared_update
        self.developer_page.set_update_status("Update downloaded and verified. Restart to install it.")
        self.close()
        if self.isVisible():
            QMessageBox.information(
                self,
                "Update Ready",
                "The update is downloaded and verified. Close SinXTan when you’re ready to install it.",
            )

    def closeEvent(self, event) -> None:
        """Ask before leaving while a cryptographic worker is running."""
        download_thread = self._update_download_thread
        if download_thread is not None:
            if not self._close_after_download_cancel:
                reply = QMessageBox.question(
                    self,
                    "Update Download in Progress",
                    "Cancel the update download and close SinXTan?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if reply != QMessageBox.StandardButton.Yes:
                    event.ignore()
                    return

                self._close_after_download_cancel = True
                if download_thread.isRunning():
                    download_thread.requestInterruption()
                progress = getattr(self, "_download_progress", None)
                if progress is not None:
                    progress.setLabelText("Cancelling the update download…")
                    progress.setCancelButton(None)
            event.ignore()
            return

        enc_running = (
            self.encrypt_page._worker is not None and self.encrypt_page._worker.isRunning()
        )
        ext_running = (
            self.extract_page._worker is not None and self.extract_page._worker.isRunning()
        )

        if enc_running or ext_running:
            reply = QMessageBox.question(
                self,
                "Operation in Progress",
                "A cryptographic operation is currently in progress. Are you sure you want to cancel and exit?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply == QMessageBox.StandardButton.Yes:
                if enc_running:
                    self.encrypt_page._worker.cancel()
                    self.encrypt_page._worker.wait(1000)
                if ext_running:
                    self.extract_page._worker.cancel()
                    self.extract_page._worker.wait(1000)
                event.accept()
            else:
                event.ignore()
                return

        check_thread = self._update_check_thread
        if check_thread is not None and check_thread.isRunning():
            self._close_after_update_check = True
            self.status_bar.showMessage("Finishing the update check before closing…")
            event.ignore()
            return

        if self._pending_update_install is not None:
            try:
                launch_update_installer(self._pending_update_install)
            except RuntimeError as error:
                QMessageBox.warning(self, "Update Could Not Start", str(error))
                event.ignore()
                return
            self._pending_update_install = None

        event.accept()

    @staticmethod
    def _update_settings() -> QSettings:
        return QSettings("SinXTan", "SinXTan")
