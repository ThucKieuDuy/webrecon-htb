"""Subprocess execution wrapper with signal handling, timeout, and process management."""

import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional
from rich.console import Console

console = Console()


class RunnerError(Exception):
    """Raised when command execution fails critically."""
    pass


class BinaryNotFoundError(RunnerError):
    """Raised when the specified binary is not present in PATH."""
    pass


class WordlistNotFoundError(RunnerError):
    """Raised when the specified wordlist file does not exist."""
    pass


def validate_wordlist(wordlist_path: str) -> Path:
    """Validate that the wordlist file exists and is accessible.

    Args:
        wordlist_path: Path to the wordlist file (supports ~ expansion).

    Returns:
        Resolved Path object.

    Raises:
        WordlistNotFoundError: If the file does not exist or is not a regular file.
    """
    if not wordlist_path:
        raise WordlistNotFoundError("Wordlist path cannot be empty.")

    expanded = Path(wordlist_path).expanduser().resolve()
    if not expanded.is_file():
        raise WordlistNotFoundError(
            f"Wordlist file not found: '{wordlist_path}'. "
            "Please check config.yaml or verify the wordlist is installed."
        )
    return expanded


@dataclass
class RunnerResult:
    """Execution result container."""

    command: List[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float

    @property
    def is_success(self) -> bool:
        return self.returncode == 0


class CommandRunner:
    """Safe subprocess execution manager."""

    @staticmethod
    def run(
        cmd: List[str],
        timeout: Optional[int] = None,
        verbose: bool = False,
        cwd: Optional[Path] = None,
    ) -> RunnerResult:
        """Run an external command via subprocess.Popen with safe signal & timeout handling.

        Args:
            cmd: Command arguments list (shell=False is strictly enforced).
            timeout: Maximum execution time in seconds.
            verbose: If True, prints status messages to console.
            cwd: Optional working directory for the child process.

        Returns:
            RunnerResult containing returncode, stdout, stderr, and duration.
        """
        if not cmd:
            raise ValueError("Command list cannot be empty.")

        binary_name = cmd[0]
        binary_path = shutil.which(binary_name)
        if not binary_path:
            raise BinaryNotFoundError(
                f"Binary '{binary_name}' was not found in $PATH. Please verify installation."
            )

        # Replace first argument with absolute path for clarity and security
        resolved_cmd = [binary_path] + cmd[1:]

        if verbose:
            console.print(f"[dim]Running: {' '.join(cmd)}[/dim]")

        start_time = time.time()
        proc: Optional[subprocess.Popen] = None

        try:
            # We use preexec_fn=os.setsid on POSIX systems so we can terminate the whole process group
            proc = subprocess.Popen(
                resolved_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=False,
                cwd=str(cwd) if cwd is not None else None,
                preexec_fn=os.setsid if hasattr(os, "setsid") else None,
            )

            stdout, stderr = proc.communicate(timeout=timeout)
            duration = time.time() - start_time

            return RunnerResult(
                command=cmd,
                returncode=proc.returncode,
                stdout=stdout or "",
                stderr=stderr or "",
                duration_seconds=duration,
            )

        except subprocess.TimeoutExpired:
            duration = time.time() - start_time
            if proc:
                CommandRunner._terminate_process_group(proc)
            console.print(f"[bold red]✗ Command timed out after {timeout}s: {' '.join(cmd)}[/bold red]")
            raise RunnerError(f"Process timed out after {timeout} seconds.")

        except KeyboardInterrupt:
            duration = time.time() - start_time
            if proc:
                CommandRunner._terminate_process_group(proc)
            console.print("\n[bold yellow]⚠️ Interrupted by user (Ctrl+C). Terminated child process gracefully.[/bold yellow]")
            raise KeyboardInterrupt()

    @staticmethod
    def _terminate_process_group(proc: subprocess.Popen, sigint_timeout: float = 5.0):
        """Send SIGINT (waiting up to sigint_timeout for state/resume flush), then SIGTERM/SIGKILL."""
        try:
            pgid = os.getpgid(proc.pid)
            # Send SIGINT to group first so tools (feroxbuster/nuclei/katana) can flush state/output
            os.killpg(pgid, signal.SIGINT)
            try:
                proc.wait(timeout=sigint_timeout)
                return
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                pass

            # If still alive, send SIGTERM
            os.killpg(pgid, signal.SIGTERM)
            try:
                proc.wait(timeout=1.5)
                return
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                pass

            # Force kill if still resistant
            os.killpg(pgid, signal.SIGKILL)
            proc.wait(timeout=1)
        except (ProcessLookupError, OSError):
            pass
