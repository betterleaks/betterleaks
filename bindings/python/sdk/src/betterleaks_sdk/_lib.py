"""Internal C ABI bindings for Betterleaks SDK (macOS and Linux)."""

from __future__ import annotations

import atexit
import base64
import contextlib
import ctypes
import json
import os
import sys
import threading
from typing import Any, Callable, Dict, Iterator, Optional, Set

from betterleaks_sdk.models import BetterleaksError, Finding

_EXPECTED_ABI_VERSION = 1


class _BlBuffer(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("len", ctypes.c_size_t)]


class _NativeLibrary:
    """Thin ctypes wrapper around bindings/c/betterleaks.h."""

    def __init__(self, lib_path: str) -> None:
        self.abi = ctypes.CDLL(lib_path)

        self.abi.bl_abi_version.argtypes = []
        self.abi.bl_abi_version.restype = ctypes.c_uint32

        self.abi.bl_scanner_new.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(_BlBuffer),
        ]
        self.abi.bl_scanner_new.restype = ctypes.c_int32

        self.abi.bl_scanner_scan.argtypes = [
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(_BlBuffer),
            ctypes.POINTER(_BlBuffer),
        ]
        self.abi.bl_scanner_scan.restype = ctypes.c_int32
        self.abi.bl_scanner_spans.argtypes = self.abi.bl_scanner_scan.argtypes
        self.abi.bl_scanner_spans.restype = ctypes.c_int32

        self.abi.bl_scanner_scan_file.argtypes = [
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(_BlBuffer),
            ctypes.POINTER(_BlBuffer),
        ]
        self.abi.bl_scanner_scan_file.restype = ctypes.c_int32

        self.abi.bl_scanner_free.argtypes = [ctypes.c_uint64]
        self.abi.bl_scanner_free.restype = ctypes.c_int32

        self.abi.bl_buffer_free.argtypes = [_BlBuffer]
        self.abi.bl_buffer_free.restype = None

        self.abi.bl_redactor_new.argtypes = self.abi.bl_scanner_new.argtypes
        self.abi.bl_redactor_new.restype = ctypes.c_int32
        self.abi.bl_redactor_redact.argtypes = self.abi.bl_scanner_scan.argtypes
        self.abi.bl_redactor_redact.restype = ctypes.c_int32
        self.abi.bl_redactor_free.argtypes = self.abi.bl_scanner_free.argtypes
        self.abi.bl_redactor_free.restype = ctypes.c_int32

        self.abi.bl_scanner_start.argtypes = [
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(_BlBuffer),
        ]
        self.abi.bl_scanner_start.restype = ctypes.c_int32
        self.abi.bl_scan_next.argtypes = [
            ctypes.c_uint64,
            ctypes.POINTER(_BlBuffer),
            ctypes.POINTER(_BlBuffer),
        ]
        self.abi.bl_scan_next.restype = ctypes.c_int32
        for function in (self.abi.bl_scan_free, self.abi.bl_scan_cancel):
            function.argtypes = [ctypes.c_uint64]
            function.restype = ctypes.c_int32

        abi = self.abi.bl_abi_version()
        if abi != _EXPECTED_ABI_VERSION:
            raise BetterleaksError(
                f"Incompatible Betterleaks native ABI version: expected {_EXPECTED_ABI_VERSION}, got {abi}"
            )

    @staticmethod
    def _decode_buffer(buf: _BlBuffer) -> bytes:
        if not buf.data or buf.len == 0:
            return b""
        return ctypes.string_at(buf.data, buf.len)

    def _raise_error(self, status: int, err_buf: _BlBuffer) -> None:
        raw = self._decode_buffer(err_buf)
        msg = raw.decode("utf-8", errors="replace").strip() if raw else ""
        raise BetterleaksError(
            msg or f"Betterleaks native error (status {status})", status
        )

    def _decode_report(self, buf: _BlBuffer) -> Dict[str, Any]:
        raw = self._decode_buffer(buf)
        try:
            report = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as err:
            raise BetterleaksError("Invalid JSON report from Betterleaks") from err
        if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
            raise BetterleaksError("Betterleaks report is missing a findings array")
        return report

    def new_handle(self, options_json: bytes, redactor: bool) -> int:
        handle = ctypes.c_uint64()
        err_buf = _BlBuffer()
        try:
            opt_ptr = options_json if options_json else None
            opt_len = len(options_json) if options_json else 0
            create = self.abi.bl_redactor_new if redactor else self.abi.bl_scanner_new
            status = create(
                opt_ptr, opt_len, ctypes.byref(handle), ctypes.byref(err_buf)
            )
            if status != 0:
                self._raise_error(status, err_buf)
            return int(handle.value)
        finally:
            self.abi.bl_buffer_free(err_buf)

    def call(self, function: Any, *args: Any, text: bool = False) -> Any:
        result = _BlBuffer()
        error = _BlBuffer()
        try:
            status = function(*args, ctypes.byref(result), ctypes.byref(error))
            if status != 0:
                self._raise_error(status, error)
            if text:
                return self._decode_buffer(result).decode("utf-8")
            return self._decode_report(result)
        finally:
            self.abi.bl_buffer_free(result)
            self.abi.bl_buffer_free(error)


class _NativeHandle:
    """Let concurrent calls finish after close without holding a lock across C."""

    def __init__(
        self, lib: _NativeLibrary, *, redactor: bool = False, **options: Any
    ) -> None:
        path = options.get("config_path")
        if path is not None:
            path = os.fsdecode(path)
            if not path or "\x00" in path:
                raise BetterleaksError(
                    "config_path must be a non-empty path without NUL"
                )
            options["config_path"] = path
        data = json.dumps({k: v for k, v in options.items() if v is not None}).encode()
        self._lib = lib
        self._free = lib.abi.bl_redactor_free if redactor else lib.abi.bl_scanner_free
        self._lock = threading.Lock()
        self._active = 0
        self._closed = False
        self._handle = lib.new_handle(data, redactor)

    @contextlib.contextmanager
    def borrow(self) -> Iterator[int]:
        with self._lock:
            if self._closed:
                raise BetterleaksError("Scanner or redactor is closed")
            self._active += 1
        try:
            yield self._handle
        finally:
            with self._lock:
                self._active -= 1
                if self._closed and self._active == 0:
                    self._free(self._handle)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                if self._active == 0:
                    self._free(self._handle)

    def __del__(self) -> None:
        if hasattr(self, "_handle"):
            with contextlib.suppress(BetterleaksError, OSError, ctypes.ArgumentError):
                self.close()


def _attributes(attributes: Optional[Dict[str, str]]) -> bytes:
    if attributes is None:
        return b""
    if not isinstance(attributes, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in attributes.items()
    ):
        raise BetterleaksError("attributes must map strings to strings")
    return json.dumps(attributes, ensure_ascii=False).encode()


class _NativeScannerBacking(_NativeHandle):
    def __init__(self, lib: _NativeLibrary, **options: Any) -> None:
        key = options.get("fingerprint_key")
        if key is not None:
            if not isinstance(key, bytes):
                raise TypeError("fingerprint_key must be bytes")
            options["fingerprint_key"] = base64.b64encode(key).decode("ascii")
        for name in ("allow_signatures", "ignored_fingerprints"):
            values = options.get(name)
            if values is not None:
                if isinstance(values, (str, bytes)):
                    raise TypeError(f"{name} must be a sequence of strings")
                options[name] = list(values)
                if not all(isinstance(v, str) for v in options[name]):
                    raise TypeError(f"{name} must be a sequence of strings")
        super().__init__(lib, **options)
        self._scans: Set[int] = set()

    def cancel(self) -> None:
        with self._lock:
            for scan in self._scans:
                self._lib.abi.bl_scan_cancel(scan)

    def source(
        self,
        data: bytes,
        options: Dict[str, Any],
        on_finding: Optional[Callable[[Finding], Optional[bool]]] = None,
    ) -> Dict[str, Any]:
        if on_finding is not None and not callable(on_finding):
            raise TypeError("on_finding must be callable")
        encoded = json.dumps(options).encode()
        cursor = ctypes.c_uint64()
        error = _BlBuffer()
        lib = self._lib
        try:
            with self.borrow() as handle:
                status = lib.abi.bl_scanner_start(
                    handle,
                    data,
                    len(data),
                    encoded,
                    len(encoded),
                    ctypes.byref(cursor),
                    ctypes.byref(error),
                )
                if status:
                    lib._raise_error(status, error)
                with self._lock:
                    self._scans.add(cursor.value)
            findings = []
            while True:
                part = lib.call(lib.abi.bl_scan_next, cursor)
                if "summary" in part:
                    part["findings"] = findings
                    return part
                if on_finding is None:
                    findings.extend(part["findings"])
                else:
                    for item in part["findings"]:
                        if on_finding(Finding.from_dict(item)) is False:
                            raise BetterleaksError("scan cancelled", 6)
        finally:
            lib.abi.bl_buffer_free(error)
            if cursor.value:
                with self._lock:
                    self._scans.discard(cursor.value)
                lib.abi.bl_scan_free(cursor)

    def scan_spans(
        self, content: str, attributes: Optional[Dict[str, str]] = None
    ) -> list:
        data, attrs = content.encode(), _attributes(attributes)
        with self.borrow() as handle:
            result = self._lib.call(
                self._lib.abi.bl_scanner_spans, handle, data, len(data),
                attrs, len(attrs), text=True,
            )
        return json.loads(result)

    def scan_string(
        self, content: str, attributes: Optional[Dict[str, str]] = None
    ) -> Dict[str, Any]:
        data, attrs = content.encode(), _attributes(attributes)
        with self.borrow() as handle:
            return self._lib.call(
                self._lib.abi.bl_scanner_scan,
                handle,
                data,
                len(data),
                attrs,
                len(attrs),
            )

    def scan_file(self, file_path: str) -> Dict[str, Any]:
        path = os.fsencode(file_path)
        if not path or b"\x00" in path:
            raise BetterleaksError("file_path must be a non-empty path without NUL")
        with self.borrow() as handle:
            return self._lib.call(
                self._lib.abi.bl_scanner_scan_file, handle, path, len(path)
            )


class _NativeRedactorBacking(_NativeHandle):
    def __init__(self, **options: Any) -> None:
        super().__init__(_get_native_library(), redactor=True, **options)
        self.max_input_bytes = options.get("max_input_bytes") or (8 << 20)

    def redact_string(self, content: str, attributes: Optional[Dict[str, str]]) -> str:
        data, attrs = content.encode(), _attributes(attributes)
        with self.borrow() as handle:
            return self._lib.call(
                self._lib.abi.bl_redactor_redact,
                handle,
                data,
                len(data),
                attrs,
                len(attrs),
                text=True,
            )


_native_lib_instance: Optional[_NativeLibrary] = None
_native_lib_lock = threading.Lock()

_default_scanner: Optional[_NativeScannerBacking] = None
_default_lock = threading.Lock()
_default_redactor: Optional[_NativeRedactorBacking] = None


def _get_native_library() -> _NativeLibrary:
    if sys.platform == "win32":
        raise BetterleaksError(
            "betterleaks-sdk supports macOS and glibc Linux only; Windows is not supported. "
            "Install 'betterleaks' or 'betterleaks-cli' on Windows."
        )

    global _native_lib_instance
    if _native_lib_instance is None:
        with _native_lib_lock:
            if _native_lib_instance is None:
                name = (
                    "libbetterleaks_ffi.dylib"
                    if sys.platform == "darwin"
                    else "libbetterleaks_ffi.so"
                )
                lib_path = os.path.join(
                    os.path.dirname(os.path.realpath(__file__)), name
                )
                try:
                    _native_lib_instance = _NativeLibrary(lib_path)
                except OSError as exc:
                    raise BetterleaksError(
                        f"Could not load packaged native library {lib_path}: {exc}"
                    ) from exc
    return _native_lib_instance


def create_backing(**options: Any) -> _NativeScannerBacking:
    return _NativeScannerBacking(_get_native_library(), **options)


def default_redactor() -> _NativeRedactorBacking:
    global _default_redactor
    with _default_lock:
        if _default_redactor is None:
            _default_redactor = _NativeRedactorBacking()
        return _default_redactor


@contextlib.contextmanager
def scan_backing(config_path: Optional[str] = None) -> Iterator[_NativeScannerBacking]:
    """Share the default scanner. Each custom-config call owns its scanner."""
    if config_path is not None:
        backing = create_backing(config_path=config_path)
        try:
            yield backing
        finally:
            backing.close()
        return

    global _default_scanner
    with _default_lock:
        if _default_scanner is None:
            _default_scanner = create_backing()
        backing = _default_scanner
    yield backing


@atexit.register
def _close_default() -> None:
    if _default_scanner is not None:
        _default_scanner.close()
    if _default_redactor is not None:
        _default_redactor.close()
