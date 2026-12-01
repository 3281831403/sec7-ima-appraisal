"""IMA style appraisal: policy rules, template digests, PCR extension, log
sequence and hash chain checks and the audit lifecycle.

An audit session moves ``ingested -> sequenced -> chained -> appraised ->
sealed`` and refuses to seal a log that still carries a deny verdict.
"""

from __future__ import annotations

import copy
import hashlib
import re

ACTIONS = ("appraise", "measure")
FUNCS = ("BPRM_CHECK", "FILE_CHECK", "FILE_MMAP")
MASKS = ("MAY_APPEND", "MAY_EXEC", "MAY_READ", "MAY_WRITE")
TEMPLATE_FIELDS = ("d-ng", "n-ng", "sig")
STAGES = ("ingested", "sequenced", "chained", "appraised", "sealed")
MAX_FSMAGIC = 0xFFFFFFFF

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")


def _hex64(value, what):
    if not isinstance(value, str) or not _HEX64.match(value):
        raise ValueError("%s must be 64 lowercase hex digits" % what)
    return value


def parse_rule(text):
    """Parse one IMA policy rule."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("rule must be a non-empty string")
    parts = text.split()
    action = parts[0]
    if action not in ACTIONS:
        raise ValueError("unknown rule action: %r" % (action,))
    fields = {}
    for token in parts[1:]:
        key, equals, value = token.partition("=")
        if not equals or not key or not value:
            raise ValueError("malformed rule field: %r" % (token,))
        if key not in ("func", "mask", "fsmagic"):
            raise ValueError("unknown rule field: %r" % (key,))
        if key in fields:
            raise ValueError("duplicate rule field: %r" % (key,))
        fields[key] = value
    for required in ("func", "mask", "fsmagic"):
        if required not in fields:
            raise ValueError("rule is missing %s" % required)
    if fields["func"] not in FUNCS:
        raise ValueError("unknown rule function: %r" % (fields["func"],))
    if fields["mask"] not in MASKS:
        raise ValueError("unknown rule mask: %r" % (fields["mask"],))
    return {
        "action": action,
        "func": fields["func"],
        "mask": fields["mask"],
        "fsmagic": _fsmagic(fields["fsmagic"]),
    }


def _fsmagic(text):
    if not isinstance(text, str) or not text.startswith("0x"):
        raise ValueError("fsmagic must be written as 0x hex")
    digits = text[2:]
    if not digits or not _HEX.match(digits):
        raise ValueError("fsmagic must be lowercase hex")
    value = int(digits, 16)
    if value > MAX_FSMAGIC:
        raise ValueError("fsmagic out of range")
    return value


def parse_template(field_list):
    """Validate an IMA template field list."""
    if not isinstance(field_list, str) or not field_list:
        raise ValueError("template must be a non-empty string")
    fields = field_list.split("|")
    if not fields:
        raise ValueError("template must declare fields")
    if fields[0] != "d-ng":
        raise ValueError("template must start with the d-ng field")
    if len(set(fields)) != len(fields):
        raise ValueError("duplicate template field")
    for field in fields:
        if field not in TEMPLATE_FIELDS:
            raise ValueError("unknown template field: %r" % (field,))
    return list(fields)


def extend_pcr(current, digest):
    """Extend a PCR value with a measurement digest."""
    _hex64(current, "current PCR value")
    _hex64(digest, "measurement digest")
    return hashlib.sha256(bytes.fromhex(current) + bytes.fromhex(digest)).hexdigest()


def entry_digest(entry):
    """Hash one measurement entry in template order."""
    if not isinstance(entry, dict):
        raise ValueError("entry must be a mapping")
    digest = _hex64(entry.get("digest"), "entry digest")
    name = entry.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("entry name must be a non-empty string")
    signature = entry.get("sig") or ""
    if signature:
        _hex64(signature, "entry signature")
    payload = "%s|%s|%s" % (digest, name, signature)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def check_sequence(entries):
    """Require contiguous sequence numbers starting at zero."""
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("the log is empty")
    expected = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("entry must be a mapping")
        seq = entry.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            raise ValueError("sequence number must be an integer")
        if seq != expected:
            raise ValueError("non contiguous sequence number: %r" % (seq,))
        expected += 1
    return expected


def check_chain(entries, initial_pcr):
    """Replay the hash chain over the whole log."""
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("the log is empty")
    _hex64(initial_pcr, "initial PCR value")
    pcr = initial_pcr
    trail = []
    for entry in entries:
        pcr = extend_pcr(pcr, entry_digest(entry))
        trail.append({"seq": entry["seq"], "pcr": pcr})
    return {"pcr": pcr, "trail": trail}


def appraise(entries, rules):
    """Decide the appraisal verdict for each entry."""
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("the log is empty")
    if not isinstance(rules, (list, tuple)) or not rules:
        raise ValueError("at least one policy rule is required")
    verdicts = []
    for entry in entries:
        matched = []
        for rule in rules:
            if rule["func"] != entry.get("func"):
                continue
            if rule["mask"] not in entry.get("masks", ()):
                continue
            if rule["fsmagic"] != entry.get("fsmagic"):
                continue
            matched.append(rule["action"])
        if "appraise" in matched and not entry.get("sig"):
            verdict = "deny"
        elif "appraise" in matched:
            verdict = "allow"
        else:
            verdict = "measure"
        verdicts.append({"seq": entry["seq"], "verdict": verdict})
    return verdicts


def open_log(entries):
    """Open an audit session at the ingested stage."""
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("the log is empty")
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("entry must be a mapping")
    return {
        "stage": "ingested",
        "entries": [dict(entry) for entry in entries],
        "sequence": None,
        "chain": None,
        "verdicts": None,
        "sealed": False,
    }


def advance_log(session, stage, payload=None):
    """Return a new audit session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live audit")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = session["stage"]
    current_index = STAGES.index(current)
    target_index = STAGES.index(stage)
    if target_index != current_index + 1:
        raise ValueError("audit stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "sequenced":
        if payload is not None:
            raise ValueError("the sequence check takes no payload")
        state["sequence"] = check_sequence(state["entries"])
    elif stage == "chained":
        state["chain"] = check_chain(state["entries"], payload)
    elif stage == "appraised":
        state["verdicts"] = appraise(state["entries"], payload)
    else:
        if payload is not None:
            raise ValueError("sealing takes no payload")
        if any(item["verdict"] == "deny" for item in state["verdicts"]):
            raise ValueError("a denied entry blocks sealing")
        state["sealed"] = True
    state["stage"] = stage
    return state