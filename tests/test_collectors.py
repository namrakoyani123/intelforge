"""Unit tests for IntelForge collectors."""

import pytest

from backend.collectors.web_scanner import (
    _is_api_candidate,
    _mask_value,
    _normalize_domain,
    _parse_openapi_paths,
    _select_scan_hosts,
)


def test_normalize_domain():
    assert _normalize_domain("https://Example.com/path") == "example.com"
    assert _normalize_domain("api.test.io:8080") == "api.test.io"


def test_mask_value():
    assert _mask_value("short") == "***"
    masked = _mask_value("AKIAIOSFODNN7EXAMPLE")
    assert "AKIA" in masked
    assert "***" in masked


def test_is_api_candidate():
    assert _is_api_candidate("/api/v1/users")
    assert _is_api_candidate("https://x.com/graphql")
    assert not _is_api_candidate("/about")


def test_parse_openapi_paths():
    spec = '{"paths": {"/api/users": {"get": {}}, "/api/auth": {"post": {}}}}'
    endpoints = _parse_openapi_paths(spec, "https://example.com")
    assert len(endpoints) == 2
    assert endpoints[0]["method"] == "GET"


def test_select_scan_hosts_prioritizes_api_subdomains():
    data = {
        "subdomains": [
            {"subdomain": "api.example.com", "source": "crt.sh"},
            {"subdomain": "www.example.com", "source": "crt.sh"},
        ],
        "live_hosts": [
            {"subdomain": "docs.example.com", "live": True},
        ],
    }
    hosts = _select_scan_hosts("example.com", data)
    assert hosts[0] == "example.com"
    assert "api.example.com" in hosts
    assert "docs.example.com" in hosts
