"""Pure domain validators shared across backend modules."""

import re
import unicodedata
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9]+")
_BCP47_LOCALE_RE = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$")


def normalize_email(email: str) -> str:
    """Normalize an email address cleanly without stripping provider-specific characters."""
    normalized = unicodedata.normalize("NFKC", email).strip().lower()
    if not normalized or "@" not in normalized:
        raise ValueError("Invalid email address format.")
    return normalized


def slugify_workspace_name(name: str, *, suffix: str | None = None) -> str:
    """Produce a valid lowercase alphanumeric-hyphen slug of 3..100 characters."""
    ascii_text = (
        unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii").lower()
    )
    base = _SLUG_CLEAN_RE.sub("-", ascii_text).strip("-")
    if not base:
        base = "workspace"
    if suffix:
        clean_suffix = _SLUG_CLEAN_RE.sub("", suffix.lower())[:12]
        max_base_len = max(3, 100 - len(clean_suffix) - 1)
        slug = f"{base[:max_base_len].rstrip('-')}-{clean_suffix}" if clean_suffix else base[:100]
    else:
        slug = base[:100]
    if len(slug) < 3:
        slug = f"{slug}-ws"[:100]
    return slug.strip("-")


def validate_safe_redirect_path(path: str | None, *, default: str = "/dashboard") -> str:
    """Prevent open redirects by permitting relative internal paths only."""
    if not path:
        return default
    candidate = path.strip()
    if not candidate.startswith("/") or candidate.startswith("//") or "\\" in candidate:
        return default
    if any(ch in candidate for ch in ("\r", "\n", "\x00")):
        return default
    return candidate


def validate_iana_timezone(tz_name: str) -> str:
    """Validate that a timezone string is a canonical IANA zone name."""
    cleaned = tz_name.strip()
    try:
        ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"Unsupported timezone: {tz_name}") from exc
    return cleaned


def validate_bcp47_locale(locale: str) -> str:
    """Validate basic BCP-47 locale tag syntax (e.g., en-IN, en-US, hi-IN)."""
    cleaned = locale.strip()
    if not _BCP47_LOCALE_RE.match(cleaned) or len(cleaned) > 35:
        raise ValueError(f"Unsupported locale format: {locale}")
    return cleaned


_SAFE_FILENAME_CHAR_RE = re.compile(r"[^A-Za-z0-9._ \-()]")


def sanitize_display_filename(raw_name: str | None, *, default_ext: str = ".pdf") -> str:
    """Sanitize a user-supplied filename for safe UI display and Content-Disposition headers.

    Never use the returned value as a storage path; object keys must always use server UUIDs.
    """
    candidate = (raw_name or "").replace("\x00", "").replace("\\", "/")
    leaf = candidate.rsplit("/", 1)[-1].strip().strip(".")
    cleaned = _SAFE_FILENAME_CHAR_RE.sub("_", leaf).strip()
    if not cleaned:
        cleaned = f"document{default_ext}"
    if default_ext and not cleaned.lower().endswith(default_ext.lower()):
        stem = cleaned[: 200 - len(default_ext)].rstrip(". ") or "document"
        cleaned = f"{stem}{default_ext}"
    return cleaned[:200]
