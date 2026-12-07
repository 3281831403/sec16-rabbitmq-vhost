"""RabbitMQ vhost permission admission.

Six ordered stages: config, vhost, user, perm, binding, publish. Each user
carries three patterns (configure, write, read); a pattern may end with a
single star and that star only ever matches a suffix.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid vhost request"
STAGES = ("config", "vhost", "user", "perm", "binding", "publish")
OPS = ("configure", "write", "read")
VHOST = re.compile(r"^[a-z][a-z0-9._-]{1,15}$")
USER = re.compile(r"^[a-z][a-z0-9_-]{2,15}$")
PATTERN = re.compile(r"^(?:[a-z0-9._-]+\*?|\*)$")
RESOURCE = re.compile(r"^[a-z][a-z0-9._-]*$")
MAX_VHOSTS = 3
MAX_USERS = 3
MAX_QUEUES = 16
MAX_SIZE = 65536
KEYS = ("vhost", "user", "op", "name", "routing_key", "binding_key", "size")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _glob(pattern, name):
    # Front-anchored match: a trailing star matches any suffix; without a
    # star the whole segment must be equal. Substring overlap never matches.
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return name == pattern


def profile():
    """Report the stage order, permission axes and numeric bounds."""
    return {
        "stages": list(STAGES),
        "ops": list(OPS),
        "vhosts": [1, MAX_VHOSTS],
        "users": [1, MAX_USERS],
        "size": [1, MAX_SIZE],
    }


def compile_vhost(document):
    """Validate the vhost document and freeze user patterns."""
    raw = _exact(document, ("vhosts", "max_queues", "max_size"))
    vhosts = []
    for item in _items(raw["vhosts"], 1, MAX_VHOSTS):
        entry = _exact(item, ("name", "users"))
        name = _text(entry["name"], 16)
        if VHOST.match(name) is None:
            _fail()
        if any(seen["name"] == name for seen in vhosts):
            _fail()
        users = []
        for item in _items(entry["users"], 1, MAX_USERS):
            known = _exact(item, ("name", "configure", "write", "read"))
            ident = _text(known["name"], 16)
            if USER.match(ident) is None:
                _fail()
            if any(seen["name"] == ident for seen in users):
                _fail()
            patterns = {}
            for op in OPS:
                value = _text(known[op], 24)
                if PATTERN.match(value) is None:
                    _fail()
                patterns[op] = value
            users.append(
                {
                    "name": ident,
                    "configure": patterns["configure"],
                    "write": patterns["write"],
                    "read": patterns["read"],
                }
            )
        vhosts.append({"name": name, "users": users})
    queues = _int(raw["max_queues"], 1, MAX_QUEUES)
    size = _int(raw["max_size"], 1, MAX_SIZE)
    return {
        "state": "configured",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "vhosts": vhosts,
        "max_queues": queues,
        "max_size": size,
    }


def enter_vhost(configured, vhost):
    """Enter one registered vhost."""
    if configured.get("state") != "configured":
        return configured
    name = _text(vhost, 16)
    known = None
    for item in configured["vhosts"]:
        if item["name"] == name:
            known = item
            break
    if known is None:
        return _skip("vhost", "unknown")
    state = dict(configured)
    state.update(
        {
            "state": "vhosted",
            "stage": "vhost",
            "stages": list(STAGES[:2]),
            "vhost": known["name"],
        }
    )
    return state


def resolve_user(vhosted, user):
    """Resolve the user record inside the vhost."""
    if vhosted.get("state") != "vhosted":
        return vhosted
    ident = _text(user, 16)
    known = None
    for item in vhosted["vhosts"]:
        if item["name"] == vhosted["vhost"]:
            for entry in item["users"]:
                if entry["name"] == ident:
                    known = entry
    if known is None:
        return _skip("user", "unknown")
    state = dict(vhosted)
    state.update(
        {
            "state": "usered",
            "stage": "user",
            "stages": list(STAGES[:3]),
            "user": known,
        }
    )
    return state


def check_permission(usered, request):
    """Check the resource name against the pattern of the requested axis."""
    if usered.get("state") != "usered":
        return usered
    body = _exact(request, KEYS)
    op = body["op"]
    if op not in OPS:
        _fail()
    name = _text(body["name"], 64)
    if RESOURCE.match(name) is None:
        _fail()
    if not _glob(usered["user"][op], name):
        return _skip("perm", "denied")
    state = dict(usered)
    state.update(
        {
            "state": "permed",
            "stage": "perm",
            "stages": list(STAGES[:4]),
            "op": op,
            "name": name,
        }
    )
    return state


def bind_queue(permed, request):
    """Match the routing key against the declared binding key."""
    if permed.get("state") != "permed":
        return permed
    body = _exact(request, KEYS)
    binding = _text(body["binding_key"], 24)
    if PATTERN.match(binding) is None:
        _fail()
    routing = _text(body["routing_key"], 64)
    if RESOURCE.match(routing) is None:
        _fail()
    if not _glob(binding, routing):
        return _skip("binding", "binding")
    state = dict(permed)
    state.update(
        {
            "state": "bound",
            "stage": "binding",
            "stages": list(STAGES[:5]),
            "binding": binding,
            "routing_key": routing,
        }
    )
    return state


def publish(bound, request, now):
    """Check the payload size and derive the delivery digest."""
    if bound.get("state") != "bound":
        return bound
    body = _exact(request, KEYS)
    size = _int(body["size"], 0, MAX_SIZE)
    if size > bound["max_size"]:
        return _skip("publish", "size")
    stamp = _int(now, 0, 10 ** 9)
    material = "|".join(
        [bound["vhost"], bound["user"]["name"], bound["routing_key"], str(size)]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
    return {
        "state": "published",
        "stage": "publish",
        "stages": list(STAGES),
        "allowed": True,
        "handle": "amqp_v_" + digest,
        "digest": digest,
        "vhost": bound["vhost"],
        "user": bound["user"]["name"],
        "op": bound["op"],
        "name": bound["name"],
        "routing_key": bound["routing_key"],
        "size": size,
        "published_at": stamp,
    }


def run_publish(document, vhost, user, request, now):
    """Drive config, vhost, user, perm, binding and publish."""
    try:
        configured = compile_vhost(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_document")
    try:
        vhosted = enter_vhost(configured, vhost)
    except (ValueError, TypeError, KeyError):
        return _rejected("vhost", "malformed_vhost")
    if vhosted["state"] != "vhosted":
        return vhosted
    try:
        usered = resolve_user(vhosted, user)
    except (ValueError, TypeError, KeyError):
        return _rejected("user", "malformed_user")
    if usered["state"] != "usered":
        return usered
    try:
        permed = check_permission(usered, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("perm", "malformed_request")
    if permed["state"] != "permed":
        return permed
    try:
        bound = bind_queue(permed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("binding", "malformed_binding")
    if bound["state"] != "bound":
        return bound
    try:
        return publish(bound, request, now)
    except (ValueError, TypeError):
        return _rejected("publish", "malformed_publish")