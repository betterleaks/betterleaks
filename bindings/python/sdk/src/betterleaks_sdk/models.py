"""Data models for betterleaks scan findings."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class BetterleaksError(Exception):
    """Native failures carry the numeric BL_* status code."""

    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Span:
    """Zero-based UTF-8 byte offsets, with an exclusive end."""

    start: int
    end: int


@dataclass
class Match:
    full: str = field(default="", repr=False)
    value: str = field(default="", repr=False)
    fingerprint: Optional[str] = None
    line: Optional[str] = field(default=None, repr=False)
    captures: Dict[str, str] = field(default_factory=dict, repr=False)
    entropy: Optional[float] = None
    context: Optional[str] = field(default=None, repr=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Match:
        return cls(
            full=data.get("full", ""),
            value=data.get("value", ""),
            fingerprint=data.get("fingerprint"),
            line=data.get("line"),
            captures=data.get("captures") or {},
            entropy=data.get("entropy"),
            context=data.get("context"),
        )

    def to_dict(self) -> Dict[str, Any]:
        res: Dict[str, Any] = {
            "full": self.full,
            "value": self.value,
            "captures": self.captures,
        }
        if self.entropy is not None:
            res["entropy"] = self.entropy
        if self.context is not None:
            res["context"] = self.context
        if self.fingerprint:
            res["fingerprint"] = self.fingerprint
        if self.line:
            res["line"] = self.line
        return res


@dataclass
class Location:
    path: Optional[str] = None
    start_line: int = 0
    end_line: int = 0
    start_column: int = 0
    end_column: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Location:
        return cls(
            path=data.get("path"),
            start_line=data.get("start_line", 0),
            end_line=data.get("end_line", 0),
            start_column=data.get("start_column", 0),
            end_column=data.get("end_column", 0),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "start_column": self.start_column,
            "end_column": self.end_column,
        }


@dataclass(repr=False)
class AnalysisAccount:
    id: Optional[str] = None
    name: Optional[str] = None
    domains: List[str] = field(default_factory=list)


@dataclass(repr=False)
class AnalysisIdentity:
    id: Optional[str] = None
    username: Optional[str] = None
    name: Optional[str] = None
    email: Optional[str] = None
    account: Optional[AnalysisAccount] = None


@dataclass(repr=False)
class Analysis:
    """Validation status and optional identity and capabilities from the configured rule."""

    status: str
    status_reason: Optional[str] = None
    status_metadata: Dict[str, Any] = field(default_factory=dict)
    severity: Optional[str] = None
    identity: Optional[AnalysisIdentity] = None
    capabilities: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Analysis:
        identity = None
        if data.get("identity"):
            fields = dict(data["identity"])
            account = fields.pop("account", None)
            identity = AnalysisIdentity(
                account=AnalysisAccount(**account) if account else None, **fields
            )
        return cls(
            status=data.get("status", ""),
            status_reason=data.get("status_reason"),
            status_metadata=data.get("status_metadata") or {},
            severity=data.get("severity"),
            identity=identity,
            capabilities=data.get("capabilities") or [],
            metadata=data.get("metadata") or {},
        )


@dataclass
class Finding(Mapping):
    rule_id: str
    description: str
    confidence: str
    match: Match
    location: Location
    tags: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def analysis(self) -> Optional[Analysis]:
        data = self.raw.get("analysis")
        return Analysis.from_dict(data) if data else None

    @property
    def secret(self) -> str:
        """Convenience property returning the matched secret value."""
        return self.match.value

    @property
    def file(self) -> Optional[str]:
        """Convenience property returning the file path if present."""
        return self.location.path

    @property
    def attributes(self) -> Dict[str, str]:
        """Source metadata, excluding the path promoted to location.path."""
        return self.raw.get("attributes") or {}

    @property
    def component_sets(self) -> List[Dict[str, Any]]:
        """Combinations of component findings for multi-part rules (e.g. AWS access/secret keys)."""
        return self.raw.get("component_sets") or []

    @property
    def encodings(self) -> List[str]:
        """List of encodings detected during decode passes."""
        return self.raw.get("encodings") or []

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Finding:
        match_data = data.get("match") or {}
        location_data = data.get("location") or {}
        return cls(
            rule_id=data.get("rule_id", ""),
            description=data.get("description", ""),
            confidence=data.get("confidence", ""),
            match=Match.from_dict(match_data),
            location=Location.from_dict(location_data),
            tags=data.get("tags") or [],
            raw=data,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding back to a dictionary, preserving extra report fields."""
        res = dict(self.raw)
        res.update(
            {
                "rule_id": self.rule_id,
                "description": self.description,
                "confidence": self.confidence,
                "secret": self.secret,
                "file": self.file,
                "match": {**(self.raw.get("match") or {}), **self.match.to_dict()},
                "location": {**(self.raw.get("location") or {}), **self.location.to_dict()},
                "tags": list(self.tags),
            }
        )
        return res

    def __getitem__(self, key: str) -> Any:
        """Allow dictionary-style access (e.g., finding['rule_id'] or finding['secret'])."""
        data = self.to_dict()
        if key in data:
            return data[key]
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        return iter(self.to_dict())

    def __len__(self) -> int:
        return len(self.to_dict())

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        return key in self.to_dict()

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)
