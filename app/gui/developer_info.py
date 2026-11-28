"""Developer information and update controls for SinXTan."""

from __future__ import annotations

from PySide6.QtCore import QUrl, Qt, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.gui.page_header import add_page_header
from app.version import (
    APP_VERSION,
    GITHUB_PROFILE_URL,
    GITHUB_RELEASES_URL,
    GITHUB_REPOSITORY_URL,
)


class DeveloperInfoPage(QWidget):
    """Project attribution, official links, and update-check status."""

    check_for_updates_requested = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._setup_ui()

    def _setup_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        container.setObjectName("scrollContent")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(36, 28, 36, 28)
        layout.setSpacing(18)

        add_page_header(
            layout,
            "ABOUT",
            "Developer info",
            "Project details, official links, and the latest SinXTan updates.",
        )

        developer_card = QFrame()
        developer_card.setObjectName("surfaceCard")
        developer_layout = QHBoxLayout(developer_card)
        developer_layout.setContentsMargins(20, 20, 20, 20)
        developer_layout.setSpacing(16)

        monogram = QLabel("SA")
        monogram.setObjectName("developerMonogram")
        monogram.setAlignment(Qt.AlignmentFlag.AlignCenter)
        monogram.setFixedSize(58, 58)
        developer_layout.addWidget(monogram, alignment=Qt.AlignmentFlag.AlignTop)

        developer_copy = QVBoxLayout()
        developer_copy.setSpacing(5)
        name = QLabel("SA-SUJON")
        name.setObjectName("developerName")
        developer_copy.addWidget(name)

        role = QLabel("Creator and maintainer")
        role.setObjectName("developerRole")
        developer_copy.addWidget(role)

        description = QLabel(
            "SinXTan is built to protect files before concealing them in lossless images."
        )
        description.setObjectName("pageDescription")
        description.setWordWrap(True)
        developer_copy.addWidget(description)

        links = QHBoxLayout()
        links.setSpacing(9)
        profile_button = QPushButton("GitHub profile")
        profile_button.setCursor(Qt.CursorShape.PointingHandCursor)
        profile_button.clicked.connect(lambda: self._open_url(GITHUB_PROFILE_URL))
        links.addWidget(profile_button)

        repository_button = QPushButton("Source repository")
        repository_button.setCursor(Qt.CursorShape.PointingHandCursor)
        repository_button.clicked.connect(lambda: self._open_url(GITHUB_REPOSITORY_URL))
        links.addWidget(repository_button)
        links.addStretch()
        developer_copy.addLayout(links)
        developer_layout.addLayout(developer_copy, 1)
        layout.addWidget(developer_card)

        update_card = QFrame()
        update_card.setObjectName("surfaceCard")
        update_layout = QVBoxLayout(update_card)
        update_layout.setContentsMargins(20, 18, 20, 18)
        update_layout.setSpacing(10)

        update_title = QLabel("App updates")
        update_title.setObjectName("formSectionTitle")
        update_layout.addWidget(update_title)

        self.version_label = QLabel(f"Installed version  ·  v{APP_VERSION}")
        self.version_label.setObjectName("specValue")
        update_layout.addWidget(self.version_label)

        self.update_status_label = QLabel(
            "Checks GitHub at startup and every six hours. Windows releases can install a verified update; source runs open the release page."
        )
        self.update_status_label.setObjectName("pageDescription")
        self.update_status_label.setWordWrap(True)
        update_layout.addWidget(self.update_status_label)

        actions = QHBoxLayout()
        actions.setSpacing(10)
        self.check_button = QPushButton("Check for updates")
        self.check_button.setObjectName("primaryButton")
        self.check_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.check_button.clicked.connect(self.check_for_updates_requested.emit)
        actions.addWidget(self.check_button)

        releases_button = QPushButton("View all releases")
        releases_button.setCursor(Qt.CursorShape.PointingHandCursor)
        releases_button.clicked.connect(lambda: self._open_url(GITHUB_RELEASES_URL))
        actions.addWidget(releases_button)
        actions.addStretch()
        update_layout.addLayout(actions)
        layout.addWidget(update_card)
        layout.addStretch(1)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def set_update_status(self, message: str, checking: bool = False) -> None:
        """Update visible status and prevent overlapping manual checks."""
        self.update_status_label.setText(message)
        self.check_button.setEnabled(not checking)
        self.check_button.setText("Checking…" if checking else "Check for updates")

    @staticmethod
    def _open_url(url: str) -> None:
        QDesktopServices.openUrl(QUrl(url))
