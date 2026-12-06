"""Public acceptance tests for RabbitMQ vhost permissions."""

from __future__ import annotations

import pytest

from rabbitvhost import (
    STAGES,
    bind_queue,
    check_permission,
    compile_vhost,
    enter_vhost,
    profile,
    publish,
    resolve_user,
    run_publish,
)

APP = "app_writer"


def user(**over):
    raw = {"name": APP, "configure": "orders-*", "write": "events-*", "read": "queue-*"}
    raw.update(over)
    return raw


def doc(**over):
    raw = {
        "vhosts": [
            {"name": "prod", "users": [user()]},
            {"name": "stage", "users": [user(name="app-reader", configure="*", write="*", read="*")]},
        ],
        "max_queues": 8,
        "max_size": 4096,
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "vhost": "prod",
        "user": APP,
        "op": "write",
        "name": "events-1",
        "routing_key": "orders-1",
        "binding_key": "orders-*",
        "size": 1024,
    }
    raw.update(over)
    return raw


def configured(**over):
    return compile_vhost(doc(**over))


def vhosted(name="prod", **over):
    return enter_vhost(configured(**over), name)


def usered(name=APP, **over):
    return resolve_user(vhosted(), name)


def permed(**over):
    return check_permission(usered(), req(**over))


def bound(**over):
    return bind_queue(permed(), req(**over))


def test_vhost_table_and_user_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["ops"] == ["configure", "write", "read"]
    assert compile_vhost(doc())["state"] == "configured"

    many = [{"name": "vh%d" % i, "users": [user()]} for i in range(4)]
    with pytest.raises(ValueError):
        compile_vhost(doc(vhosts=many))
    with pytest.raises(ValueError):
        compile_vhost(doc(vhosts=[{"name": "prod", "users": [user(), user()]}]))


def test_vhost_must_be_listed_exactly():
    state = enter_vhost(configured(), "prod2")
    assert state["state"] == "skipped" and state["reason"] == "unknown"
    assert state["stages"] == list(STAGES[:2])
    assert enter_vhost(configured(), "stage")["vhost"] == "stage"


def test_unknown_user_is_refused():
    state = resolve_user(vhosted(), "nobody")
    assert state["state"] == "skipped" and state["reason"] == "unknown"
    assert state["stages"] == list(STAGES[:3])
    assert usered()["user"]["name"] == APP


def test_permission_axis_is_honoured():
    wrong = check_permission(usered(), req(op="write", name="queue-1"))
    assert wrong["state"] == "skipped" and wrong["reason"] == "denied"

    right = check_permission(usered(), req(op="configure", name="orders-1"))
    assert right["state"] == "permed" and right["op"] == "configure"


def test_patterns_only_anchor_at_the_front():
    state = check_permission(usered(), req(op="configure", name="x-orders-1"))
    assert state["state"] == "skipped" and state["reason"] == "denied"

    assert check_permission(usered(), req(op="configure", name="orders-9"))["state"] == "permed"

    edge = publish(bound(), req(size=4096), 500)
    assert edge["state"] == "published" and edge["size"] == 4096

    done = run_publish(doc(), "prod", APP, req(), 500)
    assert done["state"] == "published" and done["stages"] == list(STAGES)
    assert done["handle"].startswith("amqp_v_") and len(done["digest"]) == 20