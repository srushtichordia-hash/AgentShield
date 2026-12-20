"""Private file storage backends and strict upload validation/extraction (Issue #16).

Supports:
- LocalFileStore: private local filesystem storage outside src/agentshield/static
  with lazy directory creation (0o700), owner-only files (0o600), O_NOFOLLOW
  symlink defenses, and strict insert-only writes (O_CREAT | O_EXCL).
- GCSFileStore: private Google Cloud Storage backend with lazy optional SDK
  import, uniform bucket-level access assumption, zero public URLs/ACLs, and
  optional object precondition (if_generation_match=0) for insert-only writes.
  Recommended GCS lifecycle rule: configure a bucket lifecycle policy (e.g.,
  Delete objects older than 7-30 days) for automatic retention/TTL cleanup.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import re
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Tuple

from . import config as config_module
from .config import Config

_STATIC_DIR = (Path(__file__).parent / "static").resolve()

ALLOWED_UPLOAD_EXTENSIONS = frozenset({".pdf", ".txt", ".md", ".csv", ".json"})

_OBJECT_KEY_RE = re.compile(
    r"^uploads/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"\.(pdf|txt|md|csv|json)\Z"
)

_CANONICAL_CONTENT_TYPES = {
    ".pdf": "application/pdf",
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".csv": "text/csv",
    ".json": "application/json",
}

_DANGEROUS_CONTENT_TYPES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/x-executable",
        "application/x-msdownload",
        "application/x-sh",
        "application/x-shellscript",
        "application/zip",
        "application/x-rar-compressed",
        "application/x-7z-compressed",
        "application/gzip",
    }
)

_ALLOWED_PDF_CONTENT_TYPES = frozenset(
    {
        "",
        "application/pdf",
        "application/octet-stream",
    }
)

_REJECTED_MAGIC_PREFIXES = (
    b"MZ",
    b"\x7fELF",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"GIF8",
    b"%!PS",
    b"\x1f\x8b",
    b"Rar!",
    b"7z\xbc\xaf",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)

_HTML_MASQUERADE_RE = re.compile(
    r"^(<!doctype\s+html|<html\b|<script\b|<svg\b|<iframe\b|<body\b|<\?xml\b)",
    re.IGNORECASE,
)

_BIDI_CONTROL_CHARS = frozenset(
    {
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

_MAX_DISPLAY_NAME_LEN = 128
_MAX_JSON_DEPTH = 64


class UploadValidationError(ValueError):
    """Raised when an uploaded file fails type, magic-byte, or content validation."""


class UploadTooLargeError(ValueError):
    """Raised when an uploaded file exceeds max_upload_bytes."""


@dataclass(frozen=True)
class ExtractedUpload:
    """Validated upload metadata and bounded extracted text."""

    display_name: str
    extension: str
    content_type: str
    size_bytes: int
    content_sha256: str
    extracted_text: str
    text_sha256: str
    page_count: Optional[int]
    truncated: bool


def validate_object_key(object_key: str) -> str:
    """Strictly validate a server-generated upload object key."""
    if not isinstance(object_key, str) or not _OBJECT_KEY_RE.fullmatch(object_key):
        raise ValueError("Invalid upload object key format.")
    return object_key


def sanitize_display_filename(filename: Optional[str]) -> Tuple[str, str]:
    """Sanitize a client-supplied filename and validate its extension.

    Strips directory components across both POSIX (`/`) and Windows (`\\`)
    separators, rejects blank names, NUL/control characters, `..`, and
    unsupported extensions, and caps display name length to 128 characters.

    Returns:
        (safe_display_name, lowercased_extension)
    """
    if not isinstance(filename, str):
        raise UploadValidationError("Filename is required.")
    if "\x00" in filename or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F or ch in _BIDI_CONTROL_CHARS
        for ch in filename
    ):
        raise UploadValidationError("Filename contains invalid control characters.")

    normalized = filename.replace("\\", "/")
    if not normalized.strip():
        raise UploadValidationError("Filename must not be blank.")
    if normalized.endswith("/"):
        raise UploadValidationError("Filename must not end with a directory separator.")

    base = normalized.rsplit("/", 1)[-1].strip()
    if not base or base in (".", ".."):
        raise UploadValidationError("Invalid filename.")

    stem, raw_ext = os.path.splitext(base)
    ext = raw_ext.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        safe_ext = ext[:32] if ext else "<none>"
        raise UploadValidationError(
            f"Unsupported file extension '{safe_ext}'. "
            f"Allowed: {', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}."
        )
    if not stem or stem in (".", ".."):
        raise UploadValidationError("Filename stem must not be blank.")

    if len(base) > _MAX_DISPLAY_NAME_LEN:
        keep_stem_len = _MAX_DISPLAY_NAME_LEN - len(ext)
        if keep_stem_len <= 0:
            raise UploadValidationError("Invalid filename length.")
        display_name = f"{stem[:keep_stem_len]}{ext}"
    else:
        display_name = f"{stem}{ext}"

    return display_name, ext


def _normalize_content_type(content_type: Optional[str]) -> str:
    if not content_type or not isinstance(content_type, str):
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def _extract_pdf_text(
    raw_bytes: bytes,
    pdf_max_pages: int,
    pdf_max_chars: int,
) -> Tuple[str, int, bool]:
    if not raw_bytes.startswith(b"%PDF-"):
        raise UploadValidationError("File content does not match PDF header signature.")

    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise UploadValidationError("PDF parser dependency is unavailable.") from exc

    try:
        reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
        if getattr(reader, "is_encrypted", False):
            raise UploadValidationError("Encrypted PDFs are not supported.")

        total_pages = len(reader.pages)
        pages_to_read = min(total_pages, pdf_max_pages)
        truncated = total_pages > pdf_max_pages

        chunks = []
        total_chars = 0
        for idx in range(pages_to_read):
            page_text = reader.pages[idx].extract_text() or ""
            if not page_text:
                continue
            if chunks:
                if total_chars >= pdf_max_chars:
                    truncated = True
                    break
                chunks.append("\n")
                total_chars += 1
            remaining = pdf_max_chars - total_chars
            if remaining <= 0:
                truncated = True
                break
            if len(page_text) > remaining:
                chunks.append(page_text[:remaining])
                total_chars = pdf_max_chars
                truncated = True
                break
            chunks.append(page_text)
            total_chars += len(page_text)

        extracted_text = "".join(chunks)
        if len(extracted_text) > pdf_max_chars:
            extracted_text = extracted_text[:pdf_max_chars]
            truncated = True
        return extracted_text, total_pages, truncated
    except UploadValidationError:
        raise
    except Exception as exc:
        raise UploadValidationError("Unable to parse uploaded PDF document.") from exc


def _check_json_depth(text: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Reject deeply nested JSON payloads before invoking json.loads."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise UploadValidationError("JSON nesting depth exceeds safe limit.")
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


def _strip_leading_html_noise(text: str) -> str:
    """Strip UTF-8 BOM, leading whitespace, and leading HTML comments."""
    cleaned = text.lstrip("\ufeff").lstrip()
    while cleaned.startswith("<!--"):
        end = cleaned.find("-->", 4)
        if end == -1:
            break
        cleaned = cleaned[end + 3 :].lstrip()
    return cleaned


def _extract_plain_text(
    raw_bytes: bytes,
    ext: str,
    pdf_max_chars: int,
) -> Tuple[str, bool]:
    if b"\x00" in raw_bytes:
        raise UploadValidationError("Binary NUL bytes are not allowed in text uploads.")

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UploadValidationError("Text upload must be valid UTF-8.") from exc

    if text:
        control_count = sum(
            1
            for ch in text
            if (ord(ch) < 0x20 and ch not in ("\t", "\n", "\r")) or ord(ch) == 0x7F
        )
        if control_count / len(text) > 0.05:
            raise UploadValidationError("Upload contains excessive binary/control characters.")

    inspected = _strip_leading_html_noise(text)
    if _HTML_MASQUERADE_RE.match(inspected):
        raise UploadValidationError("HTML/script content masquerading as text is not allowed.")

    if ext == ".json":
        _check_json_depth(text)
        try:
            json.loads(text)
        except RecursionError as exc:
            raise UploadValidationError("JSON nesting depth exceeds safe limit.") from exc
        except (json.JSONDecodeError, ValueError) as exc:
            raise UploadValidationError("Uploaded JSON file is invalid.") from exc

    truncated = False
    if len(text) > pdf_max_chars:
        text = text[:pdf_max_chars]
        truncated = True
    return text, truncated


def validate_and_extract_upload(
    filename: Optional[str],
    raw_bytes: bytes,
    content_type: Optional[str] = None,
    *,
    max_bytes: Optional[int] = None,
    pdf_max_pages: Optional[int] = None,
    pdf_max_chars: Optional[int] = None,
) -> ExtractedUpload:
    """Validate an uploaded file and extract bounded text without shell/subprocess calls."""
    cfg = config_module.config
    effective_max_bytes = cfg.max_upload_bytes if max_bytes is None else max_bytes
    effective_max_pages = cfg.pdf_max_pages if pdf_max_pages is None else pdf_max_pages
    effective_max_chars = cfg.pdf_max_chars if pdf_max_chars is None else pdf_max_chars

    display_name, ext = sanitize_display_filename(filename)

    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) == 0:
        raise UploadValidationError("Uploaded file must not be empty.")
    data = bytes(raw_bytes)
    size_bytes = len(data)
    if size_bytes > effective_max_bytes:
        raise UploadTooLargeError(
            f"Uploaded file exceeds maximum allowed size ({effective_max_bytes} bytes)."
        )

    normalized_ct = _normalize_content_type(content_type)
    if normalized_ct.startswith("image/") or normalized_ct in _DANGEROUS_CONTENT_TYPES:
        raise UploadValidationError(f"Content-Type '{normalized_ct}' is not allowed.")

    page_count: Optional[int] = None
    if ext == ".pdf":
        if normalized_ct not in _ALLOWED_PDF_CONTENT_TYPES:
            raise UploadValidationError(
                f"Content-Type '{normalized_ct}' does not match PDF file extension."
            )
        extracted_text, page_count, truncated = _extract_pdf_text(
            data, effective_max_pages, effective_max_chars
        )
    else:
        if normalized_ct == "application/pdf":
            raise UploadValidationError(
                f"Content-Type 'application/pdf' does not match '{ext}' file extension."
            )
        for prefix in _REJECTED_MAGIC_PREFIXES:
            if data.startswith(prefix):
                raise UploadValidationError(
                    "Uploaded file header matches a disallowed binary/archive format."
                )
        extracted_text, truncated = _extract_plain_text(
            data, ext, effective_max_chars
        )

    content_sha256 = hashlib.sha256(data).hexdigest()
    text_sha256 = hashlib.sha256(extracted_text.encode("utf-8")).hexdigest()

    return ExtractedUpload(
        display_name=display_name,
        extension=ext,
        content_type=_CANONICAL_CONTENT_TYPES[ext],
        size_bytes=size_bytes,
        content_sha256=content_sha256,
        extracted_text=extracted_text,
        text_sha256=text_sha256,
        page_count=page_count,
        truncated=truncated,
    )


class FileStore(ABC):
    """Abstract private object storage backend for user-uploaded files."""

    @property
    @abstractmethod
    def backend_name(self) -> str: ...

    @abstractmethod
    def put_bytes(self, object_key: str, data: bytes, content_type: str) -> None: ...

    @abstractmethod
    def get_bytes(self, object_key: str) -> bytes: ...

    @abstractmethod
    def delete_bytes(self, object_key: str) -> bool: ...

    @abstractmethod
    def exists(self, object_key: str) -> bool: ...


class LocalFileStore(FileStore):
    """Private local filesystem FileStore outside src/agentshield/static."""

    def __init__(self, root_dir: str) -> None:
        if not isinstance(root_dir, str) or not root_dir.strip():
            raise ValueError("LocalFileStore root_dir must be non-empty.")
        cleaned = root_dir.strip()
        if "\x00" in cleaned:
            raise ValueError("LocalFileStore root_dir must not contain NUL bytes.")
        resolved_root = Path(cleaned).expanduser().resolve()
        if resolved_root == _STATIC_DIR or resolved_root.is_relative_to(_STATIC_DIR):
            raise ValueError(
                "LocalFileStore root_dir must not resolve inside src/agentshield/static."
            )
        self._root_path = Path(cleaned).expanduser()
        self._root_resolved = resolved_root
        self._lock = threading.RLock()

    @property
    def backend_name(self) -> str:
        return "local"

    def _resolve_target(self, object_key: str) -> Path:
        validated = validate_object_key(object_key)
        candidate = self._root_resolved / validated
        # Check every existing path component below root is not a symlink
        uploads_dir = self._root_resolved / "uploads"
        if uploads_dir.is_symlink():
            raise ValueError("Symlinked uploads directory is forbidden.")
        if candidate.is_symlink():
            raise ValueError("Symlinked upload object is forbidden.")
        resolved = candidate.resolve()
        if not resolved.is_relative_to(self._root_resolved):
            raise ValueError("Resolved upload path escapes root directory.")
        return resolved

    def _ensure_dirs(self) -> None:
        os.makedirs(self._root_resolved, mode=0o700, exist_ok=True)
        try:
            os.chmod(self._root_resolved, 0o700)
        except OSError:
            pass
        uploads_dir = self._root_resolved / "uploads"
        if uploads_dir.is_symlink():
            raise ValueError("Symlinked uploads directory is forbidden.")
        os.makedirs(uploads_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(uploads_dir, 0o700)
        except OSError:
            pass

    def put_bytes(self, object_key: str, data: bytes, content_type: str) -> None:
        _ = content_type
        with self._lock:
            target = self._resolve_target(object_key)
            self._ensure_dirs()
            target = self._resolve_target(object_key)
            flags = (
                os.O_CREAT
                | os.O_EXCL
                | os.O_WRONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_BINARY", 0)
            )
            try:
                fd = os.open(str(target), flags, 0o600)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("Symlinked upload object is forbidden.") from exc
                raise
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("Short write to upload storage.")
                    written += n
            except BaseException:
                os.close(fd)
                try:
                    os.unlink(str(target))
                except OSError:
                    pass
                raise
            else:
                os.close(fd)
            try:
                os.chmod(str(target), 0o600)
            except OSError:
                pass

    def get_bytes(self, object_key: str) -> bytes:
        with self._lock:
            target = self._resolve_target(object_key)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            try:
                fd = os.open(str(target), flags)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("Symlinked upload object is forbidden.") from exc
                raise
            try:
                with os.fdopen(fd, "rb") as fh:
                    return fh.read()
            except BaseException:
                raise

    def delete_bytes(self, object_key: str) -> bool:
        with self._lock:
            target = self._resolve_target(object_key)
            if not target.exists():
                return False
            if target.is_symlink():
                raise ValueError("Symlinked upload object is forbidden.")
            try:
                os.unlink(str(target))
            except FileNotFoundError:
                return False
            return True

    def exists(self, object_key: str) -> bool:
        with self._lock:
            target = self._resolve_target(object_key)
            return target.is_file() and not target.is_symlink()


class GCSFileStore(FileStore):
    """Private Google Cloud Storage FileStore with lazy optional SDK import.

    Security notes:
    - Assumes uniform bucket-level access (no object ACLs or make_public calls).
    - Uses if_generation_match=0 for insert-only writes when supported.
    - Configure a GCS bucket lifecycle rule (e.g., Delete after 7-30 days) for
      automatic TTL cleanup of uploaded documents.
    """

    def __init__(
        self,
        bucket_name: str,
        prefix: str = "uploads/",
        client: Any = None,
    ) -> None:
        if not isinstance(bucket_name, str) or not bucket_name.strip():
            raise ValueError("GCSFileStore bucket_name must be non-empty.")
        self._bucket_name = bucket_name.strip()
        cleaned_prefix = prefix.strip() if isinstance(prefix, str) else "uploads/"
        if "\x00" in cleaned_prefix or "\\" in cleaned_prefix or cleaned_prefix.startswith("/"):
            raise ValueError("Invalid GCSFileStore prefix.")
        parts = [p for p in cleaned_prefix.split("/") if p]
        if ".." in parts or "." in parts:
            raise ValueError("Invalid GCSFileStore prefix.")
        if not cleaned_prefix:
            cleaned_prefix = "uploads/"
        elif not cleaned_prefix.endswith("/"):
            cleaned_prefix = f"{cleaned_prefix}/"
        self._prefix = cleaned_prefix
        self._client = client
        self._lock = threading.RLock()

    @property
    def backend_name(self) -> str:
        return "gcs"

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client
        with self._lock:
            if self._client is not None:
                return self._client
            try:
                from google.cloud import storage  # type: ignore[import-untyped]
            except ImportError as exc:
                raise ImportError(
                    "GCSFileStore requires the optional 'google-cloud-storage' package "
                    "when no client is provided."
                ) from exc
            self._client = storage.Client()
            return self._client

    def _blob_name(self, object_key: str) -> str:
        validated = validate_object_key(object_key)
        suffix = validated.split("/", 1)[1]
        return f"{self._prefix}{suffix}"

    def _blob(self, object_key: str) -> Any:
        bucket = self._ensure_client().bucket(self._bucket_name)
        return bucket.blob(self._blob_name(object_key))

    def put_bytes(self, object_key: str, data: bytes, content_type: str) -> None:
        blob = self._blob(object_key)
        try:
            blob.upload_from_string(
                data,
                content_type=content_type,
                if_generation_match=0,
            )
        except TypeError as exc:
            if "if_generation_match" not in str(exc):
                raise
            # Fallback for minimal offline mock blobs that do not accept if_generation_match.
            blob.upload_from_string(data, content_type=content_type)

    def get_bytes(self, object_key: str) -> bytes:
        blob = self._blob(object_key)
        if not blob.exists():
            raise FileNotFoundError("Uploaded object not found.")
        try:
            return bytes(blob.download_as_bytes())
        except Exception as exc:
            if type(exc).__name__ == "NotFound":
                raise FileNotFoundError("Uploaded object not found.") from exc
            raise

    def delete_bytes(self, object_key: str) -> bool:
        blob = self._blob(object_key)
        if not blob.exists():
            return False
        try:
            blob.delete()
        except Exception as exc:
            if type(exc).__name__ == "NotFound":
                return False
            raise
        return True

    def exists(self, object_key: str) -> bool:
        blob = self._blob(object_key)
        return bool(blob.exists())


def create_file_store(cfg: Optional[Config] = None) -> FileStore:
    """Create the configured FileStore backend without import-time side effects."""
    active_cfg = config_module.config if cfg is None else cfg
    backend = active_cfg.file_store_backend.strip().lower()
    if backend == "local":
        return LocalFileStore(root_dir=active_cfg.local_uploads_dir)
    if backend == "gcs":
        if not active_cfg.gcs_uploads_bucket:
            raise ValueError(
                "AGENTSHIELD_GCS_BUCKET must be non-empty when AGENTSHIELD_FILE_STORE_BACKEND='gcs'."
            )
        return GCSFileStore(
            bucket_name=active_cfg.gcs_uploads_bucket,
            prefix=active_cfg.gcs_uploads_prefix,
        )
    raise ValueError(
        f"Invalid file_store_backend={active_cfg.file_store_backend!r}; expected 'local' or 'gcs'."
    )


class _LazyFileStore(FileStore):
    """Lazy proxy that resolves against live config_module.config on each operation."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._cached_key: Optional[Tuple[str, str, Optional[str], str]] = None
        self._cached_store: Optional[FileStore] = None

    def _resolve(self) -> FileStore:
        cfg = config_module.config
        key = (
            cfg.file_store_backend,
            cfg.local_uploads_dir,
            cfg.gcs_uploads_bucket,
            cfg.gcs_uploads_prefix,
        )
        with self._lock:
            if self._cached_store is None or self._cached_key != key:
                self._cached_store = create_file_store(cfg)
                self._cached_key = key
            return self._cached_store

    @property
    def backend_name(self) -> str:
        return self._resolve().backend_name

    def put_bytes(self, object_key: str, data: bytes, content_type: str) -> None:
        self._resolve().put_bytes(object_key, data, content_type)

    def get_bytes(self, object_key: str) -> bytes:
        return self._resolve().get_bytes(object_key)

    def delete_bytes(self, object_key: str) -> bool:
        return self._resolve().delete_bytes(object_key)

    def exists(self, object_key: str) -> bool:
        return self._resolve().exists(object_key)


default_file_store: FileStore = _LazyFileStore()


def get_file_store() -> FileStore:
    """Return the active FileStore (respects monkeypatches to default_file_store or config)."""
    return default_file_store
