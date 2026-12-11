"""Native Betterleaks Python SDK.

High-performance in-process secret and credential detection powered by Go (bindings/c).
"""

import os
from io import StringIO
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from betterleaks_sdk._lib import (
    _NativeRedactorBacking,
    create_backing,
    default_redactor,
    scan_backing,
)
from betterleaks_sdk._version import __version__
from betterleaks_sdk.models import (
    Analysis,
    AnalysisAccount,
    AnalysisIdentity,
    BetterleaksError,
    Finding,
    Location,
    Match,
    Span,
)

__all__ = [
    "Analysis",
    "AnalysisIdentity",
    "AnalysisAccount",
    "BetterleaksError",
    "Finding",
    "Location",
    "Match",
    "Span",
    "scan_spans",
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
]


Path = Union[str, os.PathLike]
FindingHandler = Callable[[Finding], Optional[bool]]


def _git_options(
    revision: Optional[str] = None,
    commits: Optional[Sequence[str]] = None,
    max_commits: int = 0,
    include: Optional[Sequence[str]] = None,
    exclude: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    return {
        "revision": revision,
        "commits": commits,
        "max_commits": max_commits,
        "include": include,
        "exclude": exclude,
    }


def _findings(report: Dict[str, Any]) -> List[Finding]:
    return [Finding.from_dict(item) for item in report["findings"]]


def _container_options(
    *,
    archive: Optional[Path] = None,
    oci_layout: Optional[Path] = None,
    registry: Optional[str] = None,
    docker: Optional[str] = None,
    podman: Optional[str] = None,
    platforms: Optional[Sequence[str]] = None,
    max_file_bytes: Optional[int] = None,
    max_archive_bytes: Optional[int] = None,
    max_archive_depth: Optional[int] = None,
    use_local_credentials: bool = False,
    daemon_host: Optional[str] = None,
    timeout_ms: int = 0,
) -> Tuple[bytes, Dict[str, Any]]:
    targets = {
        "archive": archive,
        "oci_layout": oci_layout,
        "registry": registry,
        "docker": docker,
        "podman": podman,
    }
    selected = [(k, v) for k, v in targets.items() if v is not None]
    if len(selected) != 1:
        raise BetterleaksError(
            "Supply exactly one of archive, oci_layout, registry, docker or podman", 1
        )
    target, value = selected[0]
    if target in ("registry", "docker", "podman") and not isinstance(value, str):
        raise TypeError("image reference must be a string")
    opts = {
        "target": target,
        "platforms": platforms,
        "max_file_bytes": max_file_bytes,
        "max_archive_bytes": max_archive_bytes,
        "max_archive_depth": max_archive_depth,
        "use_local_credentials": use_local_credentials,
        "daemon_host": daemon_host,
    }
    return os.fsencode(value), {
        "container": {k: v for k, v in opts.items() if v is not None},
        "timeout_ms": timeout_ms,
    }


class Scanner:
    """Reusable Betterleaks scanner instance backed by the compiled Go C ABI."""

    def __init__(
        self,
        config_path: Optional[str] = None,
        config_toml: Optional[str] = None,
        workers: int = 0,
        max_decode_depth: int = 0,
        max_input_bytes: Optional[int] = None,
        max_findings: Optional[int] = None,
        redact: bool = False,
        minimum_confidence: Optional[str] = None,
        match_context: Optional[str] = None,
        allow_signatures: Optional[Sequence[str]] = None,
        ignored_fingerprints: Optional[Sequence[str]] = None,
        fingerprint_key: Optional[bytes] = None,
        validate: bool = False,
        analyze: bool = False,
    ) -> None:
        self._backing = create_backing(
            config_path=config_path,
            config_toml=config_toml,
            workers=workers,
            max_decode_depth=max_decode_depth,
            max_input_bytes=max_input_bytes,
            max_findings=max_findings,
            redact=redact,
            minimum_confidence=minimum_confidence,
            match_context=match_context,
            allow_signatures=allow_signatures,
            ignored_fingerprints=ignored_fingerprints,
            fingerprint_key=fingerprint_key,
            validate=validate,
            analyze=analyze,
        )

    def scan_spans(
        self, content: str, attributes: Optional[Dict[str, str]] = None
    ) -> List[Span]:
        """Return captured ranges in the original UTF-8 text."""
        return [Span(**s) for s in self._backing.scan_spans(content, attributes)]

    def scan_string(
        self, content: str, attributes: Optional[Dict[str, str]] = None
    ) -> List[Finding]:
        """Scan a string for secrets and credentials."""
        resp = self._backing.scan_string(content, attributes=attributes)
        return [Finding.from_dict(item) for item in resp["findings"]]

    def scan_file(self, file_path: str) -> List[Finding]:
        """Scan a regular file for secrets and credentials."""
        resp = self._backing.scan_file(file_path)
        return [Finding.from_dict(item) for item in resp["findings"]]

    def scan_string_report(
        self, content: str, attributes: Optional[Dict[str, str]] = None
    ) -> Dict[str, Any]:
        """Return the full engine report, including version, config hash and summary."""
        return self._backing.scan_string(content, attributes=attributes)

    def scan_file_report(self, file_path: str) -> Dict[str, Any]:
        """Return the full engine report for a regular file."""
        return self._backing.scan_file(file_path)

    def cancel(self) -> None:
        """Cancel all active source scans on this scanner. It remains reusable."""
        self._backing.cancel()

    def scan_container_report(
        self,
        *,
        archive: Optional[Path] = None,
        oci_layout: Optional[Path] = None,
        registry: Optional[str] = None,
        docker: Optional[str] = None,
        podman: Optional[str] = None,
        platforms: Optional[Sequence[str]] = None,
        max_file_bytes: Optional[int] = None,
        max_archive_bytes: Optional[int] = None,
        max_archive_depth: Optional[int] = None,
        use_local_credentials: bool = False,
        daemon_host: Optional[str] = None,
        timeout_ms: int = 0,
        on_finding: Optional[FindingHandler] = None,
    ) -> Dict[str, Any]:
        """Report on one archive, OCI layout, registry image or daemon image."""
        data, request = _container_options(
            archive=archive,
            oci_layout=oci_layout,
            registry=registry,
            docker=docker,
            podman=podman,
            platforms=platforms,
            max_file_bytes=max_file_bytes,
            max_archive_bytes=max_archive_bytes,
            max_archive_depth=max_archive_depth,
            use_local_credentials=use_local_credentials,
            daemon_host=daemon_host,
            timeout_ms=timeout_ms,
        )
        return self._backing.source(data, request, on_finding)

    def scan_container(
        self,
        *,
        archive: Optional[Path] = None,
        oci_layout: Optional[Path] = None,
        registry: Optional[str] = None,
        docker: Optional[str] = None,
        podman: Optional[str] = None,
        platforms: Optional[Sequence[str]] = None,
        max_file_bytes: Optional[int] = None,
        max_archive_bytes: Optional[int] = None,
        max_archive_depth: Optional[int] = None,
        use_local_credentials: bool = False,
        daemon_host: Optional[str] = None,
        timeout_ms: int = 0,
    ) -> List[Finding]:
        """Supply exactly one of archive, oci_layout, registry, docker or podman."""
        data, request = _container_options(
            archive=archive,
            oci_layout=oci_layout,
            registry=registry,
            docker=docker,
            podman=podman,
            platforms=platforms,
            max_file_bytes=max_file_bytes,
            max_archive_bytes=max_archive_bytes,
            max_archive_depth=max_archive_depth,
            use_local_credentials=use_local_credentials,
            daemon_host=daemon_host,
            timeout_ms=timeout_ms,
        )
        return _findings(self._backing.source(data, request))

    def scan_git_report(
        self,
        path: Path,
        *,
        revision: Optional[str] = None,
        commits: Optional[Sequence[str]] = None,
        max_commits: int = 0,
        include: Optional[Sequence[str]] = None,
        exclude: Optional[Sequence[str]] = None,
        timeout_ms: int = 0,
        strict: bool = True,
        on_finding: Optional[FindingHandler] = None,
    ) -> Dict[str, Any]:
        """Scan committed additions in a local repository."""
        git = _git_options(revision, commits, max_commits, include, exclude)
        return self._backing.source(
            os.fsencode(path),
            {"git": git, "timeout_ms": timeout_ms, "strict": strict},
            on_finding,
        )

    def scan_git_diff_report(
        self,
        diff: str,
        *,
        timeout_ms: int = 0,
        on_finding: Optional[FindingHandler] = None,
    ) -> Dict[str, Any]:
        """Scan additions in a Git patch supplied by the caller."""
        return self._backing.source(
            diff.encode(), {"git_diff": {}, "timeout_ms": timeout_ms}, on_finding
        )

    def scan_directory_report(
        self,
        path: Path,
        *,
        timeout_ms: int = 0,
        strict: bool = True,
        on_finding: Optional[FindingHandler] = None,
    ) -> Dict[str, Any]:
        """Scan a directory without following symlinks."""
        return self._backing.source(
            os.fsencode(path),
            {"directory": {}, "timeout_ms": timeout_ms, "strict": strict},
            on_finding,
        )

    def scan_git(
        self,
        path: Path,
        *,
        revision: Optional[str] = None,
        commits: Optional[Sequence[str]] = None,
        max_commits: int = 0,
        include: Optional[Sequence[str]] = None,
        exclude: Optional[Sequence[str]] = None,
        timeout_ms: int = 0,
    ) -> List[Finding]:
        return _findings(
            self.scan_git_report(
                path,
                revision=revision,
                commits=commits,
                max_commits=max_commits,
                include=include,
                exclude=exclude,
                timeout_ms=timeout_ms,
            )
        )

    def scan_git_diff(self, diff: str, *, timeout_ms: int = 0) -> List[Finding]:
        return _findings(self.scan_git_diff_report(diff, timeout_ms=timeout_ms))

    def scan_directory(self, path: Path, *, timeout_ms: int = 0) -> List[Finding]:
        return _findings(self.scan_directory_report(path, timeout_ms=timeout_ms))

    def close(self) -> None:
        """Release native resources held by this scanner."""
        self._backing.close()

    def __enter__(self) -> "Scanner":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


def create_scanner(
    config_path: Optional[str] = None,
    config_toml: Optional[str] = None,
    workers: int = 0,
    max_decode_depth: int = 0,
    max_input_bytes: Optional[int] = None,
    max_findings: Optional[int] = None,
    redact: bool = False,
    minimum_confidence: Optional[str] = None,
    match_context: Optional[str] = None,
    allow_signatures: Optional[Sequence[str]] = None,
    ignored_fingerprints: Optional[Sequence[str]] = None,
    fingerprint_key: Optional[bytes] = None,
    validate: bool = False,
    analyze: bool = False,
) -> Scanner:
    """Create a configured reusable Betterleaks scanner."""
    return Scanner(
        config_path=config_path,
        config_toml=config_toml,
        workers=workers,
        max_decode_depth=max_decode_depth,
        max_input_bytes=max_input_bytes,
        max_findings=max_findings,
        redact=redact,
        minimum_confidence=minimum_confidence,
        match_context=match_context,
        allow_signatures=allow_signatures,
        ignored_fingerprints=ignored_fingerprints,
        fingerprint_key=fingerprint_key,
        validate=validate,
        analyze=analyze,
    )


def scan_spans(
    content: str, config_path: Optional[str] = None, *,
    attributes: Optional[Dict[str, str]] = None,
) -> List[Span]:
    """Return captured ranges in the original UTF-8 text."""
    with scan_backing(config_path=config_path) as backing:
        return [Span(**s) for s in backing.scan_spans(content, attributes)]


def scan_string(
    content: str,
    config_path: Optional[str] = None,
    *,
    attributes: Optional[Dict[str, str]] = None,
) -> List[Finding]:
    """Scan a string for secrets and credentials.

    Args:
        content: String content to scan.
        config_path: Optional path to a custom Betterleaks configuration TOML file.

    Returns:
        A list of Finding objects.

    Raises:
        BetterleaksError: If scanning fails.
    """
    with scan_backing(config_path=config_path) as backing:
        resp = backing.scan_string(content, attributes)
    return [Finding.from_dict(item) for item in resp["findings"]]


def scan_file(file_path: str, config_path: Optional[str] = None) -> List[Finding]:
    """Scan a file for secrets and credentials.

    Args:
        file_path: Path to the file to scan.
        config_path: Optional path to a custom Betterleaks configuration TOML file.

    Returns:
        A list of Finding objects.

    Raises:
        BetterleaksError: If the file cannot be read or scanning fails.
    """
    with scan_backing(config_path=config_path) as backing:
        resp = backing.scan_file(file_path)
    return [Finding.from_dict(item) for item in resp["findings"]]


def _redact_lines(
    backing: _NativeRedactorBacking,
    chunks: Iterable[str],
    attributes: Optional[Dict[str, str]],
) -> Iterator[str]:
    # The extra byte allows a CRLF separator split between input chunks.
    limit = backing.max_input_bytes
    pending = StringIO()
    size = 0
    for chunk in chunks:
        if not isinstance(chunk, str):
            raise TypeError("expected text chunks")
        start = 0
        while start < len(chunk):
            newline = chunk.find("\n", start)
            end = len(chunk) if newline == -1 else newline
            if end - start > limit + 1 - size:
                raise BetterleaksError("line exceeds max_input_bytes", 4)
            part = chunk[start:end]
            size += len(part.encode("utf-8"))
            if size > limit + 1 or (size > limit and part and not part.endswith("\r")):
                raise BetterleaksError("line exceeds max_input_bytes", 4)
            pending.write(part)
            if newline == -1:
                break
            line = pending.getvalue()
            pending = StringIO()
            size = 0
            start = newline + 1
            crlf = line.endswith("\r")
            safe = backing.redact_string(line[:-1] if crlf else line, attributes)
            yield safe + ("\r\n" if crlf else "\n")
    if size:
        yield backing.redact_string(pending.getvalue(), attributes)


class Redactor:
    """Redact complete messages with one reusable ruleset."""

    def __init__(
        self,
        *,
        config_path: Optional[str] = None,
        config_toml: Optional[str] = None,
        workers: int = 0,
        max_decode_depth: Optional[int] = None,
        max_input_bytes: Optional[int] = None,
        replacement: Optional[str] = None,
        minimum_confidence: Optional[str] = None,
    ) -> None:
        self._backing = _NativeRedactorBacking(
            config_path=config_path,
            config_toml=config_toml,
            workers=workers,
            max_decode_depth=max_decode_depth,
            max_input_bytes=max_input_bytes,
            replacement=replacement,
            minimum_confidence=minimum_confidence,
        )

    def redact_string(
        self, content: str, attributes: Optional[Dict[str, str]] = None
    ) -> str:
        """Return text with detected values replaced. Numbering restarts per call."""
        return self._backing.redact_string(content, attributes)

    def close(self) -> None:
        self._backing.close()

    def redact_lines(
        self, chunks: Iterable[str], *, attributes: Optional[Dict[str, str]] = None
    ) -> Iterator[str]:
        """Redact LF/CRLF records lazily. Matches and numbering are per line."""
        return _redact_lines(self._backing, chunks, attributes)

    def __enter__(self) -> "Redactor":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


create_redactor = Redactor


def redact_string(content: str, *, attributes: Optional[Dict[str, str]] = None) -> str:
    """Redact a complete message with the built-in rules and [REDACTED]."""
    return default_redactor().redact_string(content, attributes)


def redact_lines(
    chunks: Iterable[str], *, attributes: Optional[Dict[str, str]] = None
) -> Iterator[str]:
    """Redact LF/CRLF records with the default redactor."""
    return _redact_lines(default_redactor(), chunks, attributes)


def scan_git(
    path: Path,
    *,
    revision: Optional[str] = None,
    commits: Optional[Sequence[str]] = None,
    max_commits: int = 0,
    include: Optional[Sequence[str]] = None,
    exclude: Optional[Sequence[str]] = None,
    timeout_ms: int = 0,
) -> List[Finding]:
    """Scan local history with optional revision, commits, max_commits, include and exclude."""
    with scan_backing() as backing:
        return _findings(
            backing.source(
                os.fsencode(path),
                {
                    "git": _git_options(
                        revision, commits, max_commits, include, exclude
                    ),
                    "timeout_ms": timeout_ms,
                },
            )
        )


def scan_git_diff(diff: str, *, timeout_ms: int = 0) -> List[Finding]:
    """Scan additions in a caller-supplied Git patch."""
    with scan_backing() as backing:
        return _findings(
            backing.source(diff.encode(), {"git_diff": {}, "timeout_ms": timeout_ms})
        )


def scan_directory(path: Path, *, timeout_ms: int = 0) -> List[Finding]:
    """Scan local files without following symlinks."""
    with scan_backing() as backing:
        return _findings(
            backing.source(
                os.fsencode(path), {"directory": {}, "timeout_ms": timeout_ms}
            )
        )


def scan_container(
    *,
    archive: Optional[Path] = None,
    oci_layout: Optional[Path] = None,
    registry: Optional[str] = None,
    docker: Optional[str] = None,
    podman: Optional[str] = None,
    platforms: Optional[Sequence[str]] = None,
    max_file_bytes: Optional[int] = None,
    max_archive_bytes: Optional[int] = None,
    max_archive_depth: Optional[int] = None,
    use_local_credentials: bool = False,
    daemon_host: Optional[str] = None,
    timeout_ms: int = 0,
) -> List[Finding]:
    """Supply exactly one of archive, oci_layout, registry, docker or podman."""
    data, request = _container_options(
        archive=archive,
        oci_layout=oci_layout,
        registry=registry,
        docker=docker,
        podman=podman,
        platforms=platforms,
        max_file_bytes=max_file_bytes,
        max_archive_bytes=max_archive_bytes,
        max_archive_depth=max_archive_depth,
        use_local_credentials=use_local_credentials,
        daemon_host=daemon_host,
        timeout_ms=timeout_ms,
    )
    with scan_backing() as backing:
        return _findings(backing.source(data, request))
