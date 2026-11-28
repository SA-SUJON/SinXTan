"""GitHub release lookup and verified Windows update downloads."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from app.version import (
    GITHUB_OWNER,
    GITHUB_REPOSITORY,
    LATEST_RELEASE_API_URL,
)


_VERSION_PATTERN = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$", re.IGNORECASE)
_SHA256_PATTERN = re.compile(r"^sha256:([0-9a-f]{64})$", re.IGNORECASE)
_MAX_RELEASE_METADATA_BYTES = 2 * 1024 * 1024
_MAX_UPDATE_BYTES = 500 * 1024 * 1024
_USER_AGENT = "SinXTan-Update-Checker"


class UpdateCheckError(Exception):
    """Raised when GitHub release data is unavailable or invalid."""


class UpdateDownloadCancelled(Exception):
    """Raised when the user cancels an update download."""


@dataclass(frozen=True)
class ReleaseAsset:
    """A Windows release executable and its published integrity metadata."""

    name: str
    download_url: str
    size: int
    sha256: str | None


@dataclass(frozen=True)
class ReleaseInfo:
    """Public metadata for the latest stable GitHub release."""

    version: str
    name: str
    page_url: str
    notes: str
    asset: ReleaseAsset | None


def _version_parts(version: str) -> tuple[int, int, int]:
    match = _VERSION_PATTERN.fullmatch(version.strip())
    if match is None:
        raise UpdateCheckError(f"Unsupported release version: {version!r}")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def is_newer_version(candidate: str, current: str) -> bool:
    """Return whether a three-part release version is newer than the app version."""
    return _version_parts(candidate) > _version_parts(current)


def _github_json_request(url: str) -> dict[str, object]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": _USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            payload = response.read(_MAX_RELEASE_METADATA_BYTES + 1)
    except (TimeoutError, OSError, urllib.error.URLError) as error:
        raise UpdateCheckError("Could not reach GitHub to check for updates.") from error

    if len(payload) > _MAX_RELEASE_METADATA_BYTES:
        raise UpdateCheckError("GitHub returned unexpectedly large release metadata.")
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise UpdateCheckError("GitHub returned invalid release metadata.") from error
    if not isinstance(value, dict):
        raise UpdateCheckError("GitHub returned an invalid release record.")
    return value


def fetch_latest_release() -> ReleaseInfo:
    """Fetch GitHub's latest stable release and its matching Windows executable."""
    data = _github_json_request(LATEST_RELEASE_API_URL)
    tag = data.get("tag_name")
    page_url = data.get("html_url")
    if not isinstance(tag, str) or not isinstance(page_url, str):
        raise UpdateCheckError("The latest GitHub release is missing its version or page URL.")

    version = tag[1:] if tag[:1].casefold() == "v" else tag
    _version_parts(version)

    parsed_page = urllib.parse.urlparse(page_url)
    expected_page_prefix = f"/{GITHUB_OWNER}/{GITHUB_REPOSITORY}/releases/tag/"
    if parsed_page.scheme != "https" or parsed_page.netloc != "github.com":
        raise UpdateCheckError("The release page URL is not a trusted GitHub URL.")
    if not parsed_page.path.startswith(expected_page_prefix):
        raise UpdateCheckError("The release page points outside the SinXTan repository.")

    raw_assets = data.get("assets", [])
    if not isinstance(raw_assets, list):
        raise UpdateCheckError("GitHub returned an invalid release asset list.")

    expected_name = f"SinXTan-{version}-windows-x64.exe"
    matching_assets = [
        asset
        for asset in raw_assets
        if isinstance(asset, dict) and asset.get("name") == expected_name
    ]
    if len(matching_assets) > 1:
        raise UpdateCheckError("The release contains duplicate Windows update files.")

    asset_info: ReleaseAsset | None = None
    if matching_assets:
        raw_asset = matching_assets[0]
        download_url = raw_asset.get("browser_download_url")
        raw_size = raw_asset.get("size")
        raw_digest = raw_asset.get("digest")
        if not isinstance(download_url, str) or not isinstance(raw_size, int):
            raise UpdateCheckError("The Windows update file metadata is incomplete.")

        parsed_download = urllib.parse.urlparse(download_url)
        expected_download_prefix = (
            f"/{GITHUB_OWNER}/{GITHUB_REPOSITORY}/releases/download/{tag}/"
        )
        if parsed_download.scheme != "https" or parsed_download.netloc != "github.com":
            raise UpdateCheckError("The update file is not hosted on trusted GitHub releases.")
        if parsed_download.path != expected_download_prefix + expected_name:
            raise UpdateCheckError("The update file URL does not match the release metadata.")
        if raw_size <= 0 or raw_size > _MAX_UPDATE_BYTES:
            raise UpdateCheckError("The Windows update file has an invalid size.")

        digest_match = _SHA256_PATTERN.fullmatch(raw_digest) if isinstance(raw_digest, str) else None
        asset_info = ReleaseAsset(
            name=expected_name,
            download_url=download_url,
            size=raw_size,
            sha256=digest_match.group(1).casefold() if digest_match else None,
        )

    raw_name = data.get("name")
    raw_notes = data.get("body")
    return ReleaseInfo(
        version=version,
        name=raw_name if isinstance(raw_name, str) and raw_name.strip() else f"SinXTan v{version}",
        page_url=page_url,
        notes=raw_notes.strip() if isinstance(raw_notes, str) else "",
        asset=asset_info,
    )


def download_release_asset(
    asset: ReleaseAsset,
    report_progress: Callable[[int], None],
    is_cancelled: Callable[[], bool],
) -> Path:
    """Download a release asset to a temporary file and verify its GitHub SHA-256."""
    if asset.sha256 is None:
        raise UpdateCheckError("GitHub did not publish a SHA-256 digest for this update.")

    request = urllib.request.Request(
        asset.download_url,
        headers={"Accept": "application/octet-stream", "User-Agent": _USER_AGENT},
    )
    file_descriptor, temp_name = tempfile.mkstemp(
        prefix=f"SinXTan-{Path(asset.name).stem}-", suffix=".exe"
    )
    temp_path = Path(temp_name)
    digest = hashlib.sha256()
    bytes_written = 0

    try:
        try:
            response_context = urllib.request.urlopen(request, timeout=30)
        except (TimeoutError, OSError, urllib.error.URLError) as error:
            raise UpdateCheckError("Could not download the update from GitHub.") from error

        with os.fdopen(file_descriptor, "wb") as output, response_context as response:
            while True:
                if is_cancelled():
                    raise UpdateDownloadCancelled
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                bytes_written += len(chunk)
                if bytes_written > asset.size or bytes_written > _MAX_UPDATE_BYTES:
                    raise UpdateCheckError("The downloaded update is larger than GitHub reported.")
                digest.update(chunk)
                output.write(chunk)
                report_progress(min(99, int(bytes_written * 100 / asset.size)))
            output.flush()
            os.fsync(output.fileno())

        if is_cancelled():
            raise UpdateDownloadCancelled
        if bytes_written != asset.size:
            raise UpdateCheckError("The downloaded update size does not match GitHub's release.")
        if digest.hexdigest() != asset.sha256:
            raise UpdateCheckError("The downloaded update failed its SHA-256 integrity check.")

        report_progress(100)
        return temp_path
    except Exception:
        try:
            os.close(file_descriptor)
        except OSError:
            pass
        temp_path.unlink(missing_ok=True)
        raise
