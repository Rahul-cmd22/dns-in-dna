"""User input validation and URL normalization."""

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit


_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


class ValidationError(ValueError):
    """Raised when an entered website cannot be safely normalized."""


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    entered: str
    hostname: str
    url: str
    allow_private: bool = False


def _valid_hostname(hostname: str, allow_private: bool) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    ascii_name = hostname.encode("idna").decode("ascii").rstrip(".")
    labels = ascii_name.split(".")
    return len(ascii_name) <= 253 and all(_LABEL.fullmatch(label) for label in labels) and (allow_private or len(labels) > 1)


def validate_target(raw: str, allow_private: bool = True) -> ValidatedTarget:
    entered = raw.strip()
    if not entered:
        raise ValidationError("Enter a domain or website URL.")
    candidate = entered if "://" in entered else f"https://{entered}"
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValidationError("Only HTTP and HTTPS website URLs are supported.")
    if parsed.username or parsed.password:
        raise ValidationError("URLs containing usernames or passwords are not supported.")
    hostname = parsed.hostname
    if hostname and not allow_private and "." not in hostname and _LABEL.fullmatch(hostname):
        raise ValidationError("Enable 'Allow Private / Local Targets' to analyze localhost or an intranet name.")
    if not hostname or not _valid_hostname(hostname, allow_private):
        raise ValidationError("Enter a valid public domain, such as example.com.")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global and not allow_private:
        raise ValidationError("Private or local addresses require Private / Local mode.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("The URL contains an invalid port.") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValidationError("The URL contains an invalid port.")
    netloc = hostname.encode("idna").decode("ascii")
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    normalized = urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))
    return ValidatedTarget(entered=entered, hostname=hostname, url=normalized, allow_private=allow_private)
