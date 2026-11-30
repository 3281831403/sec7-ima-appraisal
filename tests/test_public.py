"""Public contract tests for IMA style appraisal."""

from __future__ import annotations

import hashlib

import pytest

from imapolicy import (
    advance_log,
    check_chain,
    check_sequence,
    entry_digest,
    open_log,
    parse_rule,
    parse_template,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
SEED = "0" * 64


def entry(seq, digest=DIGEST_A, name="/bin/sh", sig=None, func="FILE_CHECK", mask="MAY_READ", fsmagic=0x9FA0):
    item = {
        "seq": seq,
        "digest": digest,
        "name": name,
        "func": func,
        "masks": [mask],
        "fsmagic": fsmagic,
    }
    if sig is not None:
        item["sig"] = sig
    return item


def test_rules_pin_mask_case_and_fsmagic_range() -> None:
    rule = parse_rule("appraise func=FILE_CHECK mask=MAY_READ fsmagic=0x9fa0")
    assert rule == {
        "action": "appraise",
        "func": "FILE_CHECK",
        "mask": "MAY_READ",
        "fsmagic": 0x9FA0,
    }
    with pytest.raises(ValueError):
        parse_rule("appraise func=FILE_CHECK mask=may_read fsmagic=0x9fa0")
    with pytest.raises(ValueError):
        parse_rule("appraise func=FILE_CHECK mask=MAY_READ fsmagic=0x100000000")


def test_templates_start_with_the_digest_field() -> None:
    assert parse_template("d-ng|n-ng|sig") == ["d-ng", "n-ng", "sig"]
    assert parse_template("d-ng|sig") == ["d-ng", "sig"]
    with pytest.raises(ValueError):
        parse_template("n-ng|d-ng")
    with pytest.raises(ValueError):
        parse_template("d-ng|sig|sig")
    with pytest.raises(ValueError):
        parse_template("d-ng|bogus")


def test_chain_matches_manual_extension() -> None:
    entries = [entry(0, digest=DIGEST_A, name="/bin/sh"), entry(1, digest=DIGEST_B, name="/bin/ls")]
    first = hashlib.sha256(("%s|/bin/sh|" % DIGEST_A).encode()).hexdigest()
    second = hashlib.sha256(("%s|/bin/ls|" % DIGEST_B).encode()).hexdigest()
    step_one = hashlib.sha256(bytes.fromhex(SEED) + bytes.fromhex(first)).hexdigest()
    step_two = hashlib.sha256(bytes.fromhex(step_one) + bytes.fromhex(second)).hexdigest()
    assert entry_digest(entries[0]) == first
    chain = check_chain(entries, SEED)
    assert chain["pcr"] == step_two
    assert [item["pcr"] for item in chain["trail"]] == [step_one, step_two]


def test_sequence_numbers_are_contiguous() -> None:
    assert check_sequence([entry(0), entry(1), entry(2)]) == 3
    with pytest.raises(ValueError):
        check_sequence([entry(0), entry(2)])
    with pytest.raises(ValueError):
        check_sequence([entry(1)])


def test_audit_stages_run_in_order() -> None:
    rules = [parse_rule("appraise func=FILE_CHECK mask=MAY_READ fsmagic=0x9fa0")]
    session = open_log([entry(0)])
    with pytest.raises(ValueError):
        advance_log(session, "appraised", rules)
    assert session["stage"] == "ingested"
    sequenced = advance_log(session, "sequenced")
    assert sequenced["sequence"] == 1
    with pytest.raises(ValueError):
        advance_log(sequenced, "sequenced")
    assert sequenced["stage"] == "sequenced"