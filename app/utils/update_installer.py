"""Stage an already verified update for safe replacement after app exit."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path


_INSTALL_SCRIPT = r"""
param(
    [int]$RunningProcessId,
    [string]$StagedPath,
    [string]$TargetPath,
    [string]$BackupPath,
    [string]$ScriptPath
)

$ErrorActionPreference = 'Stop'
$originalMoved = $false

try {
    Wait-Process -Id $RunningProcessId -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $StagedPath -PathType Leaf)) {
        throw 'The verified update file is missing.'
    }

    if (Test-Path -LiteralPath $TargetPath -PathType Leaf) {
        Move-Item -LiteralPath $TargetPath -Destination $BackupPath
        $originalMoved = $true
    }

    try {
        Move-Item -LiteralPath $StagedPath -Destination $TargetPath
    }
    catch {
        if ($originalMoved -and (Test-Path -LiteralPath $BackupPath -PathType Leaf)) {
            Move-Item -LiteralPath $BackupPath -Destination $TargetPath
            $originalMoved = $false
        }
        throw
    }

    Start-Process -FilePath $TargetPath
    $originalMoved = $false
    if (Test-Path -LiteralPath $BackupPath -PathType Leaf) {
        Remove-Item -LiteralPath $BackupPath -Force -ErrorAction SilentlyContinue
    }
}
catch {
    if ($originalMoved -and (Test-Path -LiteralPath $BackupPath -PathType Leaf)) {
        Remove-Item -LiteralPath $TargetPath -Force -ErrorAction SilentlyContinue
        Move-Item -LiteralPath $BackupPath -Destination $TargetPath -ErrorAction SilentlyContinue
    }
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show(
        "SinXTan could not finish installing the update. The previous app should remain available.`r`n`r`n$($_.Exception.Message)",
        'SinXTan update',
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    ) | Out-Null
}
finally {
    Remove-Item -LiteralPath $ScriptPath -Force -ErrorAction SilentlyContinue
}
"""


def ensure_update_can_replace(staged_file: Path) -> Path:
    """Check that the frozen Windows app can be replaced by the update helper."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        raise RuntimeError("Automatic installation is only available in the Windows app build.")

    staged_file = staged_file.resolve()
    target_file = Path(sys.executable).resolve()
    if not staged_file.is_file():
        raise RuntimeError("The verified update file could not be found.")

    try:
        with tempfile.NamedTemporaryFile(
            prefix=".sinxtan-update-check-",
            dir=target_file.parent,
            delete=True,
        ):
            pass
    except OSError as error:
        raise RuntimeError(
            "Windows does not allow SinXTan to update itself in this folder. "
            "Move SinXTan to a user-writable folder and try again."
        ) from error

    return target_file


def stage_update_next_to_app(staged_file: Path, expected_sha256: str) -> Path:
    """Copy a verified download beside the app so replacement stays on one volume."""
    target_file = ensure_update_can_replace(staged_file)
    staged_file = staged_file.resolve()
    digest = hashlib.sha256()
    copied_bytes = 0
    local_stage: Path | None = None

    try:
        with staged_file.open("rb") as source, tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=f".{target_file.stem}-update-",
            suffix=target_file.suffix,
            dir=target_file.parent,
            delete=False,
        ) as destination:
            local_stage = Path(destination.name)
            while chunk := source.read(1024 * 1024):
                digest.update(chunk)
                destination.write(chunk)
                copied_bytes += len(chunk)
            destination.flush()
            os.fsync(destination.fileno())

        if copied_bytes != staged_file.stat().st_size:
            raise RuntimeError("The verified update could not be copied next to the app.")
        if digest.hexdigest() != expected_sha256:
            raise RuntimeError("The staged update failed its SHA-256 integrity check.")
        if local_stage is None:
            raise RuntimeError("The update file could not be prepared next to the app.")
        staged_file.unlink(missing_ok=True)
        return local_stage
    except OSError as error:
        if local_stage is not None:
            local_stage.unlink(missing_ok=True)
        raise RuntimeError("Could not prepare the update beside the app.") from error
    except RuntimeError:
        if local_stage is not None:
            local_stage.unlink(missing_ok=True)
        raise


def launch_update_installer(staged_file: Path) -> None:
    """Start a hidden PowerShell helper that replaces and reopens the app."""
    target_file = ensure_update_can_replace(staged_file)
    backup_file = target_file.with_name(f"{target_file.name}.previous-{os.getpid()}")
    script_file: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="SinXTan-update-",
            suffix=".ps1",
            delete=False,
        ) as script:
            script.write(_INSTALL_SCRIPT)
            script_file = Path(script.name)

        creation_flags = subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS
        subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
                str(script_file),
                str(os.getpid()),
                str(staged_file.resolve()),
                str(target_file),
                str(backup_file),
                str(script_file),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
            close_fds=True,
        )
    except OSError:
        if script_file is not None:
            script_file.unlink(missing_ok=True)
        raise RuntimeError("Could not start the Windows update installer.") from None
