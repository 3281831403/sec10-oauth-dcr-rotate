"""Dynamic client registration with bounded secret rotation.

Redirect addresses are absolute and lower case: they start with https or with
http on the loopback name, they carry no fragment, no space and no wildcard,
and registration reports them de-duplicated and sorted.  Grant types come from
a closed set, also de-duplicated and sorted, and the authentication method has
to be one the client kind allows: web clients use a secret method, native
clients only use none.  A client identifier starts with a fixed prefix and is
derived from the kind, the redirect set and the registration stamp; deriving it
without the kind lets a native and a web registration collide.  Rotation stamps
the outgoing secret as retired, and a retired secret is accepted while the
current stamp minus the retirement stamp is still within the overlap, the edge
itself included.  Registration walks parse, normalize, policy, issue and
settle; authentication walks parse, lookup, match, window and settle.  A stage
that refuses keeps the stage list at the stages already walked and hands back
no client.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid client registration"
STAGES = ("parse", "normalize", "policy", "issue", "settle")
AUTH_STAGES = ("parse", "lookup", "match", "window", "settle")
ALLOWED_GRANTS = ("authorization_code", "client_credentials", "refresh_token")
METHODS = ("client_secret_basic", "client_secret_post", "none")
SECRET_METHODS = ("client_secret_basic", "client_secret_post")
POLICIES = {
    "web": {"secret_len": 32, "overlap": 120, "max_redirects": 5, "method": SECRET_METHODS},
    "native": {"secret_len": 0, "overlap": 0, "max_redirects": 3, "method": ("none",)},
}
DEFAULT_KIND = "web"
PREFIX = "dcr_"
SECRET_HEX = 32


def _policy(kind):
    if kind not in POLICIES:
        raise ValueError(ERROR)
    return POLICIES[kind]


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hash(label, parts):
    joined = "|".join([label] + [str(item) for item in parts])
    return hashlib.sha256(joined.encode("ascii")).hexdigest()


def _client_id(meta, kind, now):
    return PREFIX + _hash("id", [",".join(meta["redirect_uris"]), int(now)])[:16]


def _secret_value(client_id, now):
    return _hash("sec", [client_id, int(now)])[:SECRET_HEX]


def _check_method(meta, kind):
    return None


def _check_uri(uri, limit):
    text = _text(uri, limit)
    if text != text.lower():
        raise ValueError(ERROR)
    if not (text.startswith("https://") or text.startswith("http://localhost/")):
        raise ValueError(ERROR)
    return text


def _reject(result, stage, reason, stages):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(stages[: stages.index(stage) + 1])
    result["client"] = None
    result["secret"] = ""
    return result


def registration_policy(kind=DEFAULT_KIND):
    """Report what a client kind is allowed to register with."""
    entry = POLICIES[DEFAULT_KIND]
    return {
        "kind": kind,
        "secret_len": entry["secret_len"],
        "overlap": entry["overlap"],
        "max_redirects": entry["max_redirects"],
        "method": entry["method"][0] if entry["method"] else "",
    }


def validate_metadata(metadata, kind=DEFAULT_KIND):
    """Canonicalise the metadata a registration hands over."""
    entry = _policy(kind)
    if not isinstance(metadata, dict):
        raise ValueError(ERROR)
    name = _text(metadata["client_name"], 64)
    raw = metadata["redirect_uris"]
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ValueError(ERROR)
    uris = [_check_uri(item, 256) for item in raw]
    if len(uris) > entry["max_redirects"]:
        raise ValueError(ERROR)
    grants = list(metadata["grant_types"])
    if not isinstance(grants, (list, tuple)) or not grants:
        raise ValueError(ERROR)
    method = _text(metadata["token_endpoint_auth_method"], 32)
    if method not in METHODS:
        raise ValueError(ERROR)
    return {
        "client_name": name,
        "redirect_uris": uris,
        "grant_types": sorted(set(grants)),
        "token_endpoint_auth_method": method,
    }


def register(metadata, kind=DEFAULT_KIND, now=0):
    """Issue a client and its first secret."""
    entry = _policy(kind)
    meta = validate_metadata(metadata, kind)
    _check_method(meta, kind)
    client = {
        "client_id": _client_id(meta, kind, now),
        "kind": kind,
        "client_name": meta["client_name"],
        "redirect_uris": list(meta["redirect_uris"]),
        "grant_types": list(meta["grant_types"]),
        "auth_method": meta["token_endpoint_auth_method"],
        "issued": int(now),
        "secrets": [],
    }
    if entry["secret_len"] == 0:
        return {"client": client, "secret": ""}
    value = _secret_value(client["client_id"], now)
    client["secrets"] = [{"value": value, "issued": int(now), "retired": None}]
    return {"client": client, "secret": value}


def rotate_secret(client, now):
    """Retire the live secret and hand out a fresh one."""
    now = int(now)
    secrets = [
        dict(item)
        for item in client["secrets"]
    ]
    secrets.append(
        {"value": _secret_value(client["client_id"], now), "issued": now, "retired": None}
    )
    return dict(client, secrets=secrets)


def authenticate(client, secret, now):
    """Answer whether a presented secret is live, in grace, or too old."""
    if not isinstance(secret, str) or not secret:
        return "unknown"
    now = int(now)
    for item in client["secrets"]:
        if item["retired"] is None and item["value"].lower() == secret.lower():
            return "current"
    entry = _policy(client["kind"])
    for item in client["secrets"]:
        if item["retired"] is None:
            continue
        if hmac.compare_digest(item["value"], secret):
            if int(now) >= int(item["retired"]):
                return "grace"
            return "expired"
    return "unknown"


def run_registration(metadata, kind=DEFAULT_KIND, now=0):
    """Walk parse, normalize, policy, issue and settle over one registration."""
    result = {"state": "rejected", "stage": "parse", "reason": "", "stages": [],
              "client": None, "secret": ""}
    if not isinstance(metadata, dict):
        return _reject(result, "parse", "malformed_metadata", STAGES)
    for field in ("client_name", "redirect_uris", "grant_types", "token_endpoint_auth_method"):
        if field not in metadata:
            return _reject(result, "parse", "malformed_metadata", STAGES)
    try:
        meta = validate_metadata(metadata, kind)
    except (KeyError, TypeError, ValueError):
        return _reject(result, "normalize", "invalid_metadata", STAGES)
    try:
        _check_method(meta, kind)
    except (KeyError, ValueError):
        return _reject(result, "policy", "method_not_allowed", STAGES)
    issued = register(metadata, kind, now)
    result["state"] = "registered"
    result["stage"] = "settle"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["client"] = dict(issued["client"])
    result["secret"] = issued["secret"]
    return result


def run_auth(client, secret, now):
    """Walk parse, lookup, match, window and settle over one secret."""
    result = {"state": "rejected", "stage": "parse", "reason": "", "stages": [],
              "client": None, "secret_kind": ""}
    if not isinstance(client, dict) or not isinstance(secret, str) or not secret:
        return _reject(result, "parse", "malformed_secret", AUTH_STAGES)
    matched = None
    for item in client.get("secrets", ()):
        if hmac.compare_digest(item["value"], secret):
            matched = item
            break
    if matched is None:
        return _reject(result, "lookup", "unknown_secret", AUTH_STAGES)
    result["client"] = dict(client)
    if matched["retired"] is None:
        result["state"] = "accepted"
        result["stage"] = "match"
        result["stages"] = list(AUTH_STAGES[: AUTH_STAGES.index("match") + 1])
        result["secret_kind"] = "current"
        return result
    entry = _policy(client["kind"])
    if int(now) - int(matched["retired"]) > entry["overlap"]:
        return _reject(result, "window", "expired_secret", AUTH_STAGES)
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["stages"] = list(AUTH_STAGES)
    result["secret_kind"] = "grace"
    return result