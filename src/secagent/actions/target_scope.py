"""Exact target-scope validation; this module performs no network activity."""

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


class TargetNotAllowedError(ValueError):
    """Raised when a requested target is outside the explicitly configured scope."""


def _extract_host(value: str) -> str:
    raw = value.strip()
    if not raw:
        raise ValueError("Target cannot be empty")

    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("Only HTTP and HTTPS target URLs are supported")
    else:
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            parsed = urlsplit(f"//{raw}")

    if parsed.username or parsed.password:
        raise ValueError("Credentials are not allowed in target URLs")
    try:
        _ = parsed.port
    except ValueError:
        raise ValueError("Invalid target port") from None

    host = parsed.hostname
    if not host:
        raise ValueError("Target must be a hostname, IP address, or HTTP(S) URL")

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        return str(address)

    normalized = host.rstrip(".").encode("idna").decode("ascii").lower()
    if len(normalized) > 253 or not normalized:
        raise ValueError("Invalid hostname")
    labels = normalized.split(".")
    invalid_label = any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        for label in labels
    )
    invalid_character = any(
        not all(char.isalnum() or char == "-" for char in label) for label in labels
    )
    if invalid_label or invalid_character:
        raise ValueError("Invalid hostname")
    return normalized


@dataclass(frozen=True, slots=True)
class TargetScope:
    """Explicit allowlist. Hostnames match exactly; IP networks may use CIDR."""

    allowed_targets: tuple[str, ...]

    def __post_init__(self) -> None:
        normalized: list[str] = []
        for entry in self.allowed_targets:
            item = entry.strip()
            if not item:
                raise ValueError("Scope entries cannot be empty")
            if "/" in item:
                try:
                    normalized.append(str(ipaddress.ip_network(item, strict=False)))
                    continue
                except ValueError:
                    raise ValueError(f"Invalid IP network in scope: {entry!r}") from None
            normalized.append(_extract_host(item))
        object.__setattr__(self, "allowed_targets", tuple(dict.fromkeys(normalized)))

    def validate(self, target: str) -> str:
        """Return the normalized host if it is in scope, otherwise raise."""
        host = _extract_host(target)
        if host in self.allowed_targets:
            return host

        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None

        if address is not None:
            for entry in self.allowed_targets:
                try:
                    network = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                if address in network:
                    return host

        raise TargetNotAllowedError(f"Target {host!r} is outside the configured scope")
