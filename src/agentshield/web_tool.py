"""SSRF-hardened controlled HTTPS website retrieval tool (Issue #17).

Pure Python stdlib implementation featuring:
- Strict HTTPS-only URL validation and obfuscated IP blocking
- Global-unicast IP validation with explicit private/reserved/NAT64/metadata blocks
- Recursive IPv6 transition address checks (ipv4_mapped, 6to4, teredo)
- DNS-rebinding-proof IP-pinned HTTPS transport with full TLS verification & SNI
- Manual per-hop redirect loop re-running full validation & DNS checks on every hop
- Strict Content-Type allowlist, bounded streaming read, and safe HTML text extraction
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union
from urllib.parse import urljoin, urlsplit

from . import config as config_module

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
TransportCallable = Callable[
    [str, int, str, str, Dict[str, str], float, float],
    Tuple[int, Any, Any],
]

_MAX_URL_LENGTH = 2048
_CHUNK_SIZE = 16 * 1024
_DEFAULT_MAX_CHARS = 100_000
_ALLOWED_CONTENT_TYPES = frozenset({"text/html", "text/plain", "application/json"})
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_DISALLOWED_HOSTNAMES = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "metadata.goog",
    }
)
_DISALLOWED_SUFFIXES = (".localhost", ".local", ".internal")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")

_BLOCKED_NETWORKS: Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64
)

_SKIP_HTML_TAGS = frozenset(
    {
        "script",
        "style",
        "noscript",
        "template",
        "svg",
        "head",
        "iframe",
        "title",
        "textarea",
        "object",
        "noembed",
        "noframes",
        "xmp",
    }
)
_NON_VOID_SKIP_TAGS = frozenset({"script", "style"})
_BLOCK_HTML_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "dd",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "td",
        "th",
        "tr",
        "ul",
    }
)


class SSRFBlockedError(PermissionError):
    """Raised when a URL, hostname, IP, or redirect hop is blocked by SSRF protections."""


class WebFetchError(ValueError):
    """Raised when a validated HTTPS retrieval fails due to protocol, size, or content errors."""


@dataclass(frozen=True)
class WebFetchResult:
    """Bounded, redacted result of an SSRF-hardened HTTPS retrieval."""

    final_origin: str
    status_code: int
    content_type: str
    bytes_read: int
    truncated: bool
    content_sha256: str
    extracted_text: str
    redirect_count: int


def _has_forbidden_url_chars(value: str) -> bool:
    if "\\" in value:
        return True
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F) or ch.isspace():
            return True
    return False


def _is_disallowed_hostname(hostname: str) -> bool:
    lowered = hostname.lower().rstrip(".")
    if not lowered:
        return True
    if lowered in _DISALLOWED_HOSTNAMES:
        return True
    return any(lowered.endswith(suffix) for suffix in _DISALLOWED_SUFFIXES)


def _is_obfuscated_numeric_ip(hostname: str) -> bool:
    labels = hostname.split(".")
    if not labels or any(not label for label in labels):
        return False
    return all(_NUMERIC_LABEL_RE.match(label) is not None for label in labels)


def redact_url_origin(url: str) -> str:
    """Return 'https://<host>' (lowercased, bracketed if IPv6) or 'invalid'.

    Never returns query parameters, path tokens, fragments, ports, or userinfo.
    """
    if not isinstance(url, str) or not url or _has_forbidden_url_chars(url):
        return "invalid"
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "invalid"
    if parsed.scheme.lower() != "https":
        return "invalid"
    try:
        _ = parsed.port
        raw_host = parsed.hostname
    except ValueError:
        return "invalid"
    if not raw_host or "%" in raw_host:
        return "invalid"
    host = raw_host.lower().rstrip(".")
    if not host:
        return "invalid"
    if ":" in host:
        try:
            addr = ipaddress.IPv6Address(host)
        except ValueError:
            return "invalid"
        return f"https://[{addr.compressed}]"
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return "invalid"
    if (
        not ascii_host
        or _has_forbidden_url_chars(ascii_host)
        or any(ch in ascii_host for ch in ("/", "\\", "@", "%", "?", "#", ":"))
    ):
        return "invalid"
    return f"https://{ascii_host}"


def validate_ip_address(ip_str: str) -> IPAddress:
    """Validate that ip_str is a canonical, globally routable public IP address."""
    if not isinstance(ip_str, str) or not ip_str:
        raise SSRFBlockedError("Invalid empty IP address")
    if any(ch.isspace() for ch in ip_str):
        raise SSRFBlockedError("IP address must not contain whitespace")
    if "%" in ip_str:
        raise SSRFBlockedError("IPv6 zone IDs are not permitted")

    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise SSRFBlockedError("Invalid IP address literal") from exc

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            validate_ip_address(str(addr.ipv4_mapped))
        if addr.sixtofour is not None:
            validate_ip_address(str(addr.sixtofour))
        if addr.teredo is not None:
            teredo_server, teredo_client = addr.teredo
            validate_ip_address(str(teredo_server))
            validate_ip_address(str(teredo_client))

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        raise SSRFBlockedError("Destination IP address is not globally routable")

    for net in _BLOCKED_NETWORKS:
        if addr.version == net.version and addr in net:
            raise SSRFBlockedError("Destination IP address falls in a blocked network")

    return addr


def validate_url_static(
    url: str,
    allowed_ports: Tuple[int, ...] = (443,),
) -> Tuple[str, int, str]:
    """Statically validate an HTTPS URL and return (hostname, port, path_and_query)."""
    if not isinstance(url, str) or not url:
        raise SSRFBlockedError("URL must be a non-empty string")
    if len(url) > _MAX_URL_LENGTH:
        raise SSRFBlockedError("URL exceeds maximum allowed length")
    if _has_forbidden_url_chars(url):
        raise SSRFBlockedError("URL contains disallowed whitespace, control, or backslash characters")

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise SSRFBlockedError("Malformed URL") from exc

    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError("Only https:// URLs are permitted")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SSRFBlockedError("Embedded URL userinfo is not permitted")

    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise SSRFBlockedError("Invalid URL port") from exc

    if port not in allowed_ports:
        raise SSRFBlockedError("Destination port is not allowed")

    try:
        raw_hostname = parsed.hostname
    except ValueError as exc:
        raise SSRFBlockedError("Invalid URL hostname") from exc

    if not raw_hostname:
        raise SSRFBlockedError("URL hostname is missing")
    if "%" in raw_hostname:
        raise SSRFBlockedError("Percent-encoded hostnames and IPv6 zone IDs are not permitted")

    hostname = raw_hostname.lower().rstrip(".")
    if _is_disallowed_hostname(hostname):
        raise SSRFBlockedError("Destination hostname is disallowed")

    # Canonical IP literal check vs obfuscated numeric IPv4 forms
    try:
        canonical_ip = ipaddress.ip_address(hostname)
    except ValueError:
        canonical_ip = None

    if canonical_ip is not None:
        validate_ip_address(hostname)
        normalized_host = str(canonical_ip)
    else:
        if _is_obfuscated_numeric_ip(hostname):
            raise SSRFBlockedError("Obfuscated numeric IP hostnames are not permitted")
        try:
            normalized_host = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise SSRFBlockedError("Invalid internationalized hostname") from exc
        if _is_disallowed_hostname(normalized_host):
            raise SSRFBlockedError("Destination hostname is disallowed")
        if any(ch in normalized_host for ch in ("/", "\\", "@", "%", "?", "#", ":")) or _has_forbidden_url_chars(
            normalized_host
        ):
            raise SSRFBlockedError("Hostname contains disallowed characters")
        try:
            post_idna_ip = ipaddress.ip_address(normalized_host)
        except ValueError:
            post_idna_ip = None
        if post_idna_ip is not None:
            validate_ip_address(normalized_host)
            normalized_host = str(post_idna_ip)
        elif _is_obfuscated_numeric_ip(normalized_host):
            raise SSRFBlockedError("Obfuscated numeric IP hostnames are not permitted")

    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    return normalized_host, port, path_and_query


def resolve_and_validate_host(
    hostname: str,
    port: int,
    resolver: Optional[Callable[..., Iterable[Any]]] = None,
) -> List[str]:
    """Resolve hostname and require ALL returned addresses to be public global IPs."""
    if not isinstance(hostname, str) or not hostname:
        raise SSRFBlockedError("Hostname must be non-empty")
    if "%" in hostname or _has_forbidden_url_chars(hostname):
        raise SSRFBlockedError("Invalid hostname")

    cleaned = hostname.lower().rstrip(".")
    if _is_disallowed_hostname(cleaned):
        raise SSRFBlockedError("Destination hostname is disallowed")

    try:
        literal_ip = ipaddress.ip_address(cleaned)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        validated = validate_ip_address(cleaned)
        return [str(validated)]

    if _is_obfuscated_numeric_ip(cleaned):
        raise SSRFBlockedError("Obfuscated numeric IP hostnames are not permitted")

    resolve_fn = resolver or socket.getaddrinfo
    try:
        addrinfo = list(resolve_fn(cleaned, port, type=socket.SOCK_STREAM))
    except OSError as exc:
        raise SSRFBlockedError("DNS resolution failed") from exc

    if not addrinfo:
        raise SSRFBlockedError("DNS resolution returned no addresses")

    validated_ips: List[str] = []
    seen = set()
    for entry in addrinfo:
        try:
            sockaddr = entry[4]
            ip_str = sockaddr[0]
        except (IndexError, TypeError) as exc:
            raise SSRFBlockedError("Malformed DNS resolution result") from exc
        addr = validate_ip_address(ip_str)
        canonical = str(addr)
        if canonical not in seen:
            seen.add(canonical)
            validated_ips.append(canonical)

    if not validated_ips:
        raise SSRFBlockedError("DNS resolution returned no valid public addresses")

    return validated_ips


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP address with full TLS/SNI verification."""

    def __init__(
        self,
        hostname: str,
        port: int,
        pinned_ip: str,
        connect_timeout: float,
        read_timeout: float,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ssl_context = context if context is not None else ssl.create_default_context()
        super().__init__(host=hostname, port=port, timeout=connect_timeout, context=ssl_context)
        self._server_hostname = hostname
        self._pinned_ip = pinned_ip
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            timeout=self._connect_timeout,
        )
        try:
            tls_sock = self._context.wrap_socket(
                raw_sock,
                server_hostname=self._server_hostname,
            )
        except Exception:
            raw_sock.close()
            raise
        try:
            tls_sock.settimeout(self._read_timeout)
        except Exception:
            tls_sock.close()
            raise
        self.sock = tls_sock


class _ClosingResponseStream:
    """Wrap an HTTPResponse so closing the stream also closes the underlying connection."""

    def __init__(self, conn: http.client.HTTPSConnection, response: http.client.HTTPResponse) -> None:
        self._conn = conn
        self._response = response

    def read(self, size: int = _CHUNK_SIZE) -> bytes:
        return self._response.read(size)

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._conn.close()


def _default_pinned_transport(
    hostname: str,
    port: int,
    pinned_ip: str,
    path_and_query: str,
    headers: Dict[str, str],
    connect_timeout: float,
    read_timeout: float,
) -> Tuple[int, http.client.HTTPMessage, _ClosingResponseStream]:
    conn = _PinnedHTTPSConnection(
        hostname=hostname,
        port=port,
        pinned_ip=pinned_ip,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
    )
    try:
        conn.putrequest("GET", path_and_query, skip_host=True, skip_accept_encoding=True)
        for header_name, header_val in headers.items():
            conn.putheader(header_name, header_val)
        conn.endheaders()
        response = conn.getresponse()
    except Exception:
        conn.close()
        raise
    return response.status, response.headers, _ClosingResponseStream(conn, response)


def _get_headers_ci(headers: Any, name: str) -> List[str]:
    if headers is None:
        return []
    target = name.lower()
    if hasattr(headers, "get_all") and not isinstance(headers, dict):
        # Supports http.client.HTTPMessage (returns all duplicate headers)
        values = headers.get_all(name)
        if values:
            return [str(v) for v in values if v is not None]
        return []
    if hasattr(headers, "get") and not isinstance(headers, dict):
        val = headers.get(name)
        return [str(val)] if val is not None else []
    if isinstance(headers, Mapping):
        return [
            str(v)
            for k, v in headers.items()
            if isinstance(k, str) and k.lower() == target and v is not None
        ]
    if isinstance(headers, Iterable):
        results: List[str] = []
        for item in headers:
            if isinstance(item, tuple) and len(item) == 2:
                k, v = item
                if isinstance(k, str) and k.lower() == target and v is not None:
                    results.append(str(v))
        return results
    return []


def _get_header_ci(headers: Any, name: str) -> Optional[str]:
    values = _get_headers_ci(headers, name)
    return values[0] if values else None


class _SafeTextHTMLParser(HTMLParser):
    """Pure-Python HTML text extractor that skips executable/non-content subtrees."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_stack: List[str] = []
        self._parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        lower = tag.lower()
        if lower in _SKIP_HTML_TAGS:
            self._skip_stack.append(lower)
        elif not self._skip_stack and lower in _BLOCK_HTML_TAGS:
            self._parts.append(" ")

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        lower = tag.lower()
        if lower in _NON_VOID_SKIP_TAGS:
            self._skip_stack.append(lower)
        elif not self._skip_stack and lower in _BLOCK_HTML_TAGS:
            self._parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in _SKIP_HTML_TAGS:
            for idx in range(len(self._skip_stack) - 1, -1, -1):
                if self._skip_stack[idx] == lower:
                    del self._skip_stack[idx:]
                    break
        elif not self._skip_stack and lower in _BLOCK_HTML_TAGS:
            self._parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self._skip_stack and data:
            self._parts.append(data)

    def handle_comment(self, data: str) -> None:
        # Always drop HTML comments.
        return

    def get_text(self) -> str:
        return " ".join("".join(self._parts).split())


def _extract_safe_text_with_truncation(
    raw_bytes: bytes,
    content_type: str,
    max_chars: int = _DEFAULT_MAX_CHARS,
) -> Tuple[str, bool]:
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    decoded = raw_bytes.decode("utf-8", errors="replace")
    if media_type == "text/html":
        parser = _SafeTextHTMLParser()
        parser.feed(decoded)
        parser.close()
        text = parser.get_text()
    else:
        text = decoded

    if len(text) > max_chars:
        return text[:max_chars], True
    return text, False


def extract_safe_text(
    raw_bytes: bytes,
    content_type: str,
    max_chars: int = _DEFAULT_MAX_CHARS,
) -> str:
    """Safely extract bounded plain text from HTML, plain text, or JSON bytes."""
    text, _truncated = _extract_safe_text_with_truncation(
        raw_bytes,
        content_type,
        max_chars=max_chars,
    )
    return text


def fetch_webpage_safe(
    url: str,
    *,
    connect_timeout: Optional[float] = None,
    read_timeout: Optional[float] = None,
    max_bytes: Optional[int] = None,
    max_redirects: Optional[int] = None,
    allowed_ports: Optional[Tuple[int, ...]] = None,
    resolver: Optional[Callable[..., Iterable[Any]]] = None,
    transport: Optional[TransportCallable] = None,
) -> WebFetchResult:
    """Fetch a public HTTPS webpage with SSRF validation, IP pinning, and bounded reads."""
    cfg = config_module.config
    eff_connect_timeout = (
        cfg.web_fetch_connect_timeout_seconds
        if connect_timeout is None
        else connect_timeout
    )
    eff_read_timeout = (
        cfg.web_fetch_read_timeout_seconds if read_timeout is None else read_timeout
    )
    eff_max_bytes = cfg.web_fetch_max_bytes if max_bytes is None else max_bytes
    eff_max_redirects = (
        cfg.web_fetch_max_redirects if max_redirects is None else max_redirects
    )
    eff_allowed_ports = (
        cfg.web_fetch_allowed_ports if allowed_ports is None else allowed_ports
    )

    transport_fn = transport or _default_pinned_transport
    current_url = url
    total_deadline = time.monotonic() + eff_connect_timeout + eff_read_timeout * 2

    for redirect_count in range(eff_max_redirects + 1):
        if time.monotonic() > total_deadline:
            raise WebFetchError("Fetch exceeded total deadline")

        hostname, port, path_and_query = validate_url_static(
            current_url,
            allowed_ports=eff_allowed_ports,
        )
        validated_ips = resolve_and_validate_host(hostname, port, resolver=resolver)
        pinned_ip = validated_ips[0]

        host_header = f"[{hostname}]" if ":" in hostname else hostname
        if port != 443:
            host_header = f"{host_header}:{port}"
        request_headers = {
            "Host": host_header,
            "User-Agent": "AgentShield/1.0",
            "Accept": "text/html, text/plain, application/json",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

        try:
            status_code, response_headers, body_stream = transport_fn(
                hostname,
                port,
                pinned_ip,
                path_and_query,
                request_headers,
                eff_connect_timeout,
                eff_read_timeout,
            )
        except (SSRFBlockedError, WebFetchError):
            raise
        except Exception as exc:
            raise WebFetchError(f"Network request failed ({type(exc).__name__})") from None

        try:
            if status_code in _REDIRECT_STATUS_CODES:
                location = _get_header_ci(response_headers, "Location")
                if not location or not isinstance(location, str) or not location.strip():
                    raise WebFetchError("Redirect response missing Location header")
                if redirect_count >= eff_max_redirects:
                    raise SSRFBlockedError("Too many redirects")
                cleaned_location = location.strip()
                if _has_forbidden_url_chars(cleaned_location):
                    raise SSRFBlockedError("Redirect Location contains disallowed characters")
                current_url = urljoin(current_url, cleaned_location)
                continue

            if status_code < 200 or status_code >= 300:
                raise WebFetchError(f"HTTP status {status_code}")

            raw_content_type = _get_header_ci(response_headers, "Content-Type") or ""
            media_type = raw_content_type.split(";", 1)[0].strip().lower()
            if media_type not in _ALLOWED_CONTENT_TYPES:
                raise WebFetchError(
                    f"Disallowed content type: {media_type or 'missing'}"
                )

            ce_values = _get_headers_ci(response_headers, "Content-Encoding")
            for raw_ce in ce_values:
                for enc_part in raw_ce.split(","):
                    enc = enc_part.strip().lower()
                    if enc and enc != "identity":
                        raise WebFetchError(f"Unsupported Content-Encoding: {enc}")

            cl_values = _get_headers_ci(response_headers, "Content-Length")
            if cl_values:
                parsed_lengths: List[int] = []
                for raw_cl in cl_values:
                    cleaned_cl = raw_cl.strip()
                    if not _ASCII_DIGITS_RE.fullmatch(cleaned_cl):
                        raise WebFetchError("Invalid Content-Length header")
                    parsed_lengths.append(int(cleaned_cl))
                if len(set(parsed_lengths)) > 1:
                    raise WebFetchError("Conflicting Content-Length headers")
                if parsed_lengths[0] > eff_max_bytes:
                    raise WebFetchError("Response exceeded maximum byte limit")

            buf = bytearray()
            try:
                while True:
                    if time.monotonic() > total_deadline:
                        raise WebFetchError("Fetch exceeded total deadline")
                    chunk = body_stream.read(_CHUNK_SIZE)
                    if time.monotonic() > total_deadline:
                        raise WebFetchError("Fetch exceeded total deadline")
                    if not chunk:
                        break
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8", errors="replace")
                    if len(buf) + len(chunk) > eff_max_bytes:
                        raise WebFetchError("Response exceeded maximum byte limit")
                    buf.extend(chunk)
            except (SSRFBlockedError, WebFetchError):
                raise
            except Exception as exc:
                raise WebFetchError(
                    f"Response read failed ({type(exc).__name__})"
                ) from None

            raw_bytes = bytes(buf)
            content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            extracted_text, truncated = _extract_safe_text_with_truncation(
                raw_bytes,
                media_type,
                max_chars=_DEFAULT_MAX_CHARS,
            )
            return WebFetchResult(
                final_origin=redact_url_origin(current_url),
                status_code=status_code,
                content_type=media_type,
                bytes_read=len(raw_bytes),
                truncated=truncated,
                content_sha256=content_sha256,
                extracted_text=extracted_text,
                redirect_count=redirect_count,
            )
        finally:
            close_fn = getattr(body_stream, "close", None)
            if callable(close_fn):
                close_fn()

    raise SSRFBlockedError("Too many redirects")


__all__ = [
    "SSRFBlockedError",
    "WebFetchError",
    "WebFetchResult",
    "extract_safe_text",
    "fetch_webpage_safe",
    "redact_url_origin",
    "resolve_and_validate_host",
    "validate_ip_address",
    "validate_url_static",
]
