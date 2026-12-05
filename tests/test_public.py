"""Public tests for DoH padding profiles."""

from __future__ import annotations

import hashlib

import pytest

from dohpad import (
    STAGES,
    canonical_profile,
    check_messages,
    check_padding,
    describe_profile,
    digest_of,
    judge_policy,
    parse_profile,
    run_profile,
)


def profile(query_block=128, response_block=468, max_padding=512):
    return {
        "query_block": query_block,
        "response_block": response_block,
        "max_padding": max_padding,
    }


def msg(kind="query", length=87, edns=True, padded_to=128, do=False):
    return {
        "kind": kind,
        "length": length,
        "edns": edns,
        "padded_to": padded_to,
        "do": do,
    }


def document(profile_value=None, messages=None):
    return {
        "profile": profile() if profile_value is None else dict(profile_value),
        "messages": [msg(), msg("response", 1000, True, 1404)]
        if messages is None
        else list(messages),
    }


def checked(raw):
    return check_messages(parse_profile(raw))


def padded(raw):
    return check_padding(check_messages(parse_profile(raw)))


def test_profile_canonical_bytes_and_digest():
    front = describe_profile()
    assert front["stages"] == list(STAGES)
    assert front["spec_blocks"] == {"query": 128, "response": 468}
    assert front["min_block"] == 64
    assert canonical_profile({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_profile(document())
    assert parsed["state"] == "profile" and parsed["stages"] == ["profile"]
    assert parsed["blocks"] == {"query": 128, "response": 468}
    assert digest_of(document()) == hashlib.sha256(canonical_profile(document())).hexdigest()
    with pytest.raises(ValueError):
        describe_profile("lax")


def test_profile_block_sizes():
    with pytest.raises(ValueError):
        parse_profile(document(profile_value=profile(query_block=101)))
    with pytest.raises(ValueError):
        parse_profile(document(profile_value=profile(query_block=8)))
    with pytest.raises(ValueError):
        parse_profile(document(profile_value=profile(response_block=4_097)))
    with pytest.raises(ValueError):
        parse_profile(document(profile_value=profile(max_padding=4_097)))
    with pytest.raises(ValueError):
        parse_profile(document(profile_value=profile(query_block=-64)))

    kept = parse_profile(document(profile_value=profile(query_block=0, response_block=0)))
    assert kept["blocks"] == {"query": 0, "response": 0}
    assert kept["max_padding"] == 512


def test_message_envelopes():
    with pytest.raises(ValueError):
        checked(document(messages=[msg(kind="notify")]))
    with pytest.raises(ValueError):
        checked(document(messages=[msg(length=8)]))
    with pytest.raises(ValueError):
        checked(document(messages=[msg(length=65_536)]))
    with pytest.raises(ValueError):
        checked(document(messages=[msg(edns="yes")]))
    broken = msg()
    broken["extra"] = 1
    with pytest.raises(ValueError):
        checked(document(messages=[broken]))

    kept = checked(document(messages=[msg(kind="response", length=12, padded_to=468)]))
    assert kept["state"] == "message" and kept["stages"] == list(STAGES[:2])


def test_padding_rules():
    with pytest.raises(ValueError):
        padded(document(messages=[msg(length=200, padded_to=128)]))
    with pytest.raises(ValueError):
        padded(document(messages=[msg(length=100, padded_to=128, edns=False)]))
    with pytest.raises(ValueError):
        padded(document(messages=[msg(length=87, padded_to=200)]))

    exact = padded(document(messages=[msg(length=100, padded_to=128)], profile_value=profile(max_padding=28)))
    assert exact["padding"] == 28 and exact["stages"] == list(STAGES[:3])

    with pytest.raises(ValueError):
        padded(
            document(
                messages=[msg(length=60, padded_to=128)],
                profile_value=profile(max_padding=27),
            )
        )


def test_policy_defaults_and_verdicts():
    custom = document(profile_value=profile(query_block=256), messages=[msg(length=200, padded_to=256)])
    with pytest.raises(ValueError):
        judge_policy(padded(custom), "strict")
    soft = judge_policy(padded(custom), "relaxed")
    assert soft["weak"] is True and soft["stages"] == list(STAGES[:4])

    no_edns = document(messages=[msg(length=87, padded_to=87, edns=False)])
    with pytest.raises(ValueError):
        judge_policy(padded(no_edns), "strict")
    assert judge_policy(padded(no_edns), "relaxed")["weak"] is True

    out = run_profile(document(profile_value=profile(query_block=101)), "relaxed")
    assert out["stage"] == "profile" and out["stages"] == ["profile"]
    out = run_profile(document(messages=[msg(kind="notify")]), "relaxed")
    assert out["stage"] == "message" and out["stages"] == list(STAGES[:2])
    out = run_profile(document(messages=[msg(length=200, padded_to=128)]), "relaxed")
    assert out["stage"] == "padding" and out["stages"] == list(STAGES[:3])
    out = run_profile(
        document(profile_value=profile(query_block=256), messages=[msg(length=200, padded_to=256)]),
        "strict",
    )
    assert out["stage"] == "policy" and out["stages"] == list(STAGES[:4])
    assert out["padding"] == 0 and out["messages"] == []

    good = run_profile(document(), "strict")
    assert good["state"] == "accepted" and good["stages"] == list(STAGES)
    assert good["padding"] == 445 and good["weak"] is False