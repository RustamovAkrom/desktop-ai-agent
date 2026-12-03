import pytest

from secagent.actions.target_scope import TargetNotAllowedError, TargetScope


def test_exact_domain_and_url_are_allowed() -> None:
    scope = TargetScope(("example.com",))
    assert scope.validate("https://EXAMPLE.com/login") == "example.com"


def test_subdomain_is_not_implicitly_allowed() -> None:
    scope = TargetScope(("example.com",))
    with pytest.raises(TargetNotAllowedError):
        scope.validate("api.example.com")


def test_ip_network_is_supported() -> None:
    scope = TargetScope(("192.0.2.0/24",))
    assert scope.validate("192.0.2.15") == "192.0.2.15"


def test_out_of_scope_ip_is_rejected() -> None:
    scope = TargetScope(("192.0.2.0/24",))
    with pytest.raises(TargetNotAllowedError):
        scope.validate("198.51.100.10")


def test_url_credentials_are_rejected() -> None:
    scope = TargetScope(("example.com",))
    with pytest.raises(ValueError):
        scope.validate("https://user:password@example.com")


def test_non_http_scheme_is_rejected() -> None:
    scope = TargetScope(("example.com",))
    with pytest.raises(ValueError):
        scope.validate("ftp://example.com")


def test_invalid_host_port_is_rejected() -> None:
    scope = TargetScope(("example.com",))
    with pytest.raises(ValueError):
        scope.validate("example.com:not-a-port")
