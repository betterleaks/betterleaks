"""Betterleaks CLI and native scanning API on supported platforms."""

import sys

from betterleaks._version import __version__

if sys.platform != "win32":
    from betterleaks_sdk import (
        Analysis as Analysis,
        AnalysisAccount as AnalysisAccount,
        AnalysisIdentity as AnalysisIdentity,
        BetterleaksError,
        Finding as Finding,
        Location as Location,
        Match as Match,
        Span as Span,
        scan_spans,
        Scanner,
        Redactor,
        create_redactor,
        redact_string,
        redact_lines,
        create_scanner,
        scan_file,
        scan_container,
        scan_directory,
        scan_git,
        scan_git_diff,
        scan_string,
    )
else:
    class BetterleaksError(RuntimeError):
        """This platform supports the CLI only."""

    def _unsupported(*args, **kwargs):
        raise BetterleaksError(
            "The native Betterleaks Python SDK is unavailable on Windows. "
            "Use the betterleaks CLI to scan on this platform."
        )

    create_redactor = Redactor = redact_string = redact_lines = _unsupported
    scan_container = scan_directory = scan_git = scan_git_diff = _unsupported
    create_scanner = Scanner = scan_file = scan_string = scan_spans = _unsupported

__all__ = [
    "BetterleaksError",
    "Scanner",
    "Redactor",
    "create_redactor",
    "redact_string",
    "redact_lines",
    "__version__",
    "create_scanner",
    "scan_file",
    "scan_container",
    "scan_directory",
    "scan_git_diff",
    "scan_git",
    "scan_string",
    "scan_spans",
]

if sys.platform != "win32":
    __all__ += ["Analysis", "AnalysisAccount", "AnalysisIdentity", "Finding", "Location", "Match", "Span"]
