"""DoH padding profiles: block sizes, message padding and policy gating."""

from __future__ import annotations

import hashlib
import json

ERROR = "profile refused"
STAGES = ("profile", "message", "padding", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
KINDS = ("query", "response")
SPEC_BLOCKS = {"query": 128, "response": 468}
MIN_LENGTH = 12
MAX_LENGTH = 65_535
MAX_BLOCK = 4_096
MAX_PADDING = 4_096
MIN_BLOCK = 64
MAX_MESSAGES = 8


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _block(value):
    block = _int(value, 0, MAX_BLOCK)
    if block == 0:
        return 0
    if block < MIN_BLOCK or block % 4:
        raise ValueError(ERROR)
    return block


def canonical_profile(raw):
    """Serialize a padding input into the bytes the endpoint compares."""
    return json.dumps(raw, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a padding input."""
    return hashlib.sha256(canonical_profile(raw)).hexdigest()


def describe_profile(policy=DEFAULT_POLICY):
    """Report the padding vocabulary and the profile budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "kinds": list(KINDS),
        "spec_blocks": dict(SPEC_BLOCKS),
        "min_block": MIN_BLOCK,
        "max_block": MAX_BLOCK,
        "max_padding": MAX_PADDING,
        "max_messages": MAX_MESSAGES,
        "min_length": MIN_LENGTH,
        "max_length": MAX_LENGTH,
        "stages": list(STAGES),
    }


def parse_profile(raw):
    """Validate the profile blocks, the padding cap and the message list."""
    if not isinstance(raw, dict) or set(raw) != {"profile", "messages"}:
        raise ValueError(ERROR)
    body = raw["profile"]
    if not isinstance(body, dict) or set(body) != {"query_block", "response_block", "max_padding"}:
        raise ValueError(ERROR)
    query_block = _block(body["query_block"])
    response_block = _block(body["response_block"])
    max_padding = _int(body["max_padding"], 0, MAX_PADDING)
    messages = raw["messages"]
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise ValueError(ERROR)
    return {
        "state": "profile",
        "stage": "profile",
        "stages": list(STAGES[:1]),
        "blocks": {"query": query_block, "response": response_block},
        "max_padding": max_padding,
        "source": raw,
        "messages": [],
        "padding": 0,
        "weak": False,
        "policy": DEFAULT_POLICY,
    }


def check_messages(state):
    """Check every message envelope and its padding target type."""
    if state.get("state") != "profile":
        return state
    entries = []
    for item in state["source"]["messages"]:
        if not isinstance(item, dict) or set(item) != {"kind", "length", "edns", "padded_to", "do"}:
            raise ValueError(ERROR)
        kind = _text(item["kind"], 8)
        if kind not in KINDS:
            raise ValueError(ERROR)
        length = _int(item["length"], MIN_LENGTH, MAX_LENGTH)
        if not isinstance(item["edns"], bool) or not isinstance(item["do"], bool):
            raise ValueError(ERROR)
        padded_to = _int(item["padded_to"], 0, MAX_LENGTH)
        entries.append(
            {
                "kind": kind,
                "length": length,
                "edns": item["edns"],
                "do": item["do"],
                "padded_to": padded_to,
            }
        )
    out = dict(state)
    out["messages"] = sorted(entries, key=lambda entry: (entry["kind"], entry["length"]))
    out["state"] = "message"
    out["stage"] = "message"
    out["stages"] = list(STAGES[:2])
    return out


def check_padding(state):
    """Check the padded lengths against the blocks and the padding cap."""
    if state.get("state") != "message":
        return state
    total = 0
    for item in state["messages"]:
        block = state["blocks"][item["kind"]]
        if item["padded_to"] < item["length"]:
            raise ValueError(ERROR)
        if not item["edns"] or block == 0:
            if item["padded_to"] != item["length"]:
                raise ValueError(ERROR)
        elif item["padded_to"] % block:
            raise ValueError(ERROR)
        pad = item["padded_to"] - item["length"]
        if pad > state["max_padding"]:
            raise ValueError(ERROR)
        total += pad
    out = dict(state)
    out["padding"] = total
    out["state"] = "padded"
    out["stage"] = "padding"
    out["stages"] = list(STAGES[:3])
    return out


def judge_policy(state, policy=DEFAULT_POLICY):
    """Judge the block sizes, the EDNS reliance and the weak flag."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "padded":
        return state
    if policy == "strict":
        for kind in KINDS:
            if state["blocks"][kind] != SPEC_BLOCKS[kind]:
                raise ValueError(ERROR)
        for item in state["messages"]:
            if not item["edns"]:
                raise ValueError(ERROR)
    weak = any(
        state["blocks"][item["kind"]] != SPEC_BLOCKS[item["kind"]] or not item["edns"]
        for item in state["messages"]
    )
    out = dict(state)
    out["weak"] = weak
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "padding": 0,
        "messages": [],
        "weak": False,
    }


def run_profile(raw, policy=DEFAULT_POLICY):
    """Walk profile, message, padding, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_profile(raw)
    except ValueError:
        return _refuse("profile", "profile_malformed")
    try:
        checked = check_messages(parsed)
    except ValueError:
        return _refuse("message", "message_refused")
    try:
        padded = check_padding(checked)
    except ValueError:
        return _refuse("padding", "padding_refused")
    try:
        judged = judge_policy(padded, policy)
    except ValueError:
        return _refuse("policy", "policy_denied")
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "blocks": dict(judged["blocks"]),
        "padding": judged["padding"],
        "weak": judged["weak"],
        "policy": policy,
    }