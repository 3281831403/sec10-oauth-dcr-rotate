"""Public smoke tests for client registration and secret rotation."""

from __future__ import annotations

import pytest

from dcrrot import (
    AUTH_STAGES,
    STAGES,
    authenticate,
    register,
    registration_policy,
    rotate_secret,
    run_auth,
    run_registration,
    validate_metadata,
)

META = {
    "client_name": "portal",
    "redirect_uris": ["https://b.example/cb", "https://a.example/cb"],
    "grant_types": ["refresh_token", "authorization_code"],
    "token_endpoint_auth_method": "client_secret_basic",
}
NATIVE = {
    "client_name": "app",
    "redirect_uris": ["http://localhost/cb"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
}


def test_policy_reports_each_client_kind() -> None:
    web = registration_policy()
    assert (web["kind"], web["secret_len"], web["overlap"]) == ("web", 32, 120)
    assert web["max_redirects"] == 5
    native = registration_policy("native")
    assert (native["secret_len"], native["overlap"], native["max_redirects"]) == (0, 0, 3)
    assert native["method"] == "none"
    with pytest.raises(ValueError):
        registration_policy("spa")


def test_metadata_is_canonical_and_addresses_are_plain() -> None:
    meta = validate_metadata(
        dict(
            META,
            redirect_uris=[
                "https://b.example/cb",
                "https://a.example/cb",
                "https://a.example/cb",
            ],
        )
    )
    assert meta["redirect_uris"] == ["https://a.example/cb", "https://b.example/cb"]
    assert meta["grant_types"] == ["authorization_code", "refresh_token"]
    for bad in ("https://x.example/*", "https://X.example/cb", "https://x.example/cb#f",
                "ftp://x.example/cb"):
        with pytest.raises(ValueError):
            validate_metadata(dict(META, redirect_uris=[bad]))
    with pytest.raises(ValueError):
        validate_metadata(dict(META, grant_types=("authorization_code", "implicit")))


def test_registration_returns_a_kind_bound_identifier_and_secret() -> None:
    issued = register(META, now=100)
    client = issued["client"]
    assert client["client_id"].startswith("dcr_")
    assert len(client["client_id"]) == len("dcr_") + 16
    assert len(issued["secret"]) == 32
    assert client["grant_types"] == ["authorization_code", "refresh_token"]
    native = register(NATIVE, "native", now=100)
    assert native["secret"] == ""
    assert native["client"]["secrets"] == []
    assert native["client"]["client_id"] != client["client_id"]
    with pytest.raises(ValueError):
        register(dict(META, token_endpoint_auth_method="none"), "web", 0)
    with pytest.raises(ValueError):
        register(NATIVE, "web", 0)


def test_rotation_keeps_one_secret_in_grace_and_then_expires_it() -> None:
    issued = register(META, now=100)
    client, first = issued["client"], issued["secret"]
    assert authenticate(client, first, 110) == "current"
    rotated = rotate_secret(client, 200)
    assert rotated["secrets"][0]["retired"] == 200
    assert authenticate(rotated, first, 320) == "grace"
    assert authenticate(rotated, first, 321) == "expired"
    live = [item for item in rotated["secrets"] if item["retired"] is None][0]
    assert authenticate(rotated, live["value"], 320) == "current"
    with pytest.raises(ValueError):
        rotate_secret(register(NATIVE, "native", 0)["client"], 10)


def test_both_pipelines_walk_their_stages() -> None:
    out = run_registration(META, now=100)
    assert out["state"] == "registered"
    assert out["stage"] == "settle"
    assert out["stages"] == list(STAGES)
    broken = run_registration(
        {
            "client_name": "x",
            "redirect_uris": [],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
        }
    )
    assert broken["state"] == "rejected"
    assert broken["stage"] == "normalize"
    assert broken["stages"] == ["parse", "normalize"]
    assert broken["client"] is None
    auth = run_auth(out["client"], out["secret"], 110)
    assert auth["state"] == "accepted"
    assert auth["secret_kind"] == "current"
    rotated = rotate_secret(out["client"], 300)
    grace = run_auth(rotated, out["secret"], 400)
    assert grace["state"] == "accepted"
    assert grace["secret_kind"] == "grace"
    assert grace["stages"] == list(AUTH_STAGES)
    late = run_auth(rotated, out["secret"], 421)
    assert late["stage"] == "window"
    assert late["stages"] == ["parse", "lookup", "match", "window"]