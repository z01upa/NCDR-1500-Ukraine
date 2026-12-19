"""Verify the consistency of read-only W32A and BeNeLux trace packets.

No emulator, live service or attestation. Even a complete trace requires
independent inspection of the instrumentation that produced it.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

BASE = "8d6a884638d8426c2827a63d80ef1a1646106bfc"
ROM_PATH = r"\Windows\LK841_17.fnt"
ROM_WITNESSES = {
    (0, 64): "4218763263bba92a61700b55546c581e7e7fd1286cb89245cf75505181a49553",
}
BNL_PATH = r"\CDROM\DB\BNLZ.MP0"
BNL_ISO = "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
BNL_PACKED = "eeb1718fa726253866a3f5d50b7ce999b9bcfd2f02fd978053ecf6a24126dc2c"
BNL_DECODED = "d0d078360f124fd9d583db7b7ba3eb70e6c6822e5781032130757cd564c053c9"
BNL_OFFSET, BNL_SIZE, BNL_LOGICAL_SIZE = 18686688, 12740, 21578
SHA = re.compile(r"[a-f0-9]{64}\Z")
ORIGINAL = (
    ("media_lock", ("volume",)),
    ("open", ("handle", "volume", "path")),
    ("seek", ("handle", "offset", "position")),
    ("read", ("handle", "offset", "requested", "received", "buffer", "capture")),
    ("inflate", ("input", "input_buffer", "output", "decoded")),
    ("close", ("handle",)),
)
ROM = (
    ("service_created", ("service", "methods", "api_set")),
    ("service_registered", ("service_number", "api_set")),
    ("open", ("handle", "volume", "path")),
    ("seek", ("handle", "offset", "position")),
    ("read", ("handle", "offset", "requested", "received", "buffer", "capture")),
    ("close", ("handle",)),
)


def require(condition, text):
    if not condition:
        raise ValueError(text)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate key: {key}")
        result[key] = value
    return result


def load(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def shape(obj, expected, label):
    require(isinstance(obj, dict) and set(obj) == set(expected), f"{label}: unexpected fields")


def nat(x):
    return type(x) is int and x >= 0


def token(x):
    return isinstance(x, str) and bool(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,96}", x))


def handle_token(x):
    if not token(x) or x.lower() in {"invalid", "null", "-1"}:
        return False
    if re.fullmatch(r"(?i)0x[0-9a-f]{1,16}", x) or re.fullmatch(r"[0-9]{1,20}", x):
        number = int(x, 16 if x[:2].lower() == "0x" else 10)
        return 0 < number < (1 << 32) - 1
    return not x.lower().startswith("0x") and not x.isdecimal()


def artifact(root, r, limit=None):
    shape(r, ("file", "sha256"), "artifact")
    require(isinstance(r["file"], str) and isinstance(r["sha256"], str)
            and SHA.fullmatch(r["sha256"]), "invalid artifact")
    p = Path(r["file"])
    f = (root / p).resolve()
    require(not p.is_absolute() and ".." not in p.parts and f.is_relative_to(root)
            and f.is_file(), "missing or out-of-scope artifact")
    require(limit is None or f.stat().st_size <= limit, "capture too large")
    with f.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == r["sha256"],
                "artifact SHA-256 mismatch")
    return f


def assess(trace, trace_root, plan, plan_root):
    shape(plan, ("base", "stage", "path", "offset", "read_size", "reference", "reference_offset", "decoded_reference"), "plan")
    shape(trace, ("base", "stage", "scope", "session", "run_log", "events", "state"), "trace")
    require(trace["base"] == plan["base"] == BASE and trace["stage"] == plan["stage"]
            and plan["stage"] in ("rom_file", "benelux_mp0"), "incorrect phase or baseline")
    require(trace["scope"] in ("operator_claimed_live", "blocked", "synthetic"),
            "unknown capture scope")
    require(token(trace["session"]), "invalid session ID")
    require(nat(plan["offset"]) and nat(plan["read_size"]) and 0 < plan["read_size"] <= 1 << 20,
            "invalid reference range")
    require(isinstance(plan["path"], str) and plan["path"].startswith("\\")
            and ".." not in plan["path"].split("\\"), "invalid native path")
    trace_root, plan_root = trace_root.resolve(), plan_root.resolve()
    run_log = artifact(trace_root, trace["run_log"], limit=1 << 26)
    require(run_log.stat().st_size > 0, "empty run log")
    reference = artifact(plan_root, plan["reference"])
    require(not run_log.samefile(reference), "reference cannot stand in for run log")
    with reference.open("rb") as stream:
        require(nat(plan["reference_offset"]), "invalid reference offset")
        stream.seek(plan["reference_offset"])
        expected = stream.read(plan["read_size"])
    require(len(expected) == plan["read_size"], "reference range is truncated")
    rules = ROM if plan["stage"] == "rom_file" else ORIGINAL
    if rules == ROM:
        require(plan["decoded_reference"] is None, "unexpected ROM decode reference")
        if trace["scope"] != "synthetic":
            require(plan["path"].casefold() == ROM_PATH.casefold()
                    and hashlib.sha256(expected).hexdigest() ==
                    ROM_WITNESSES.get((plan["offset"], plan["read_size"])), "not a pinned ROM-file control")
    else:
        decoded_ref = artifact(plan_root, plan["decoded_reference"], limit=1 << 20)
        require(decoded_ref.stat().st_size > 0, "empty independent decode")
        if trace["scope"] != "synthetic":
            require(plan["path"].upper() == BNL_PATH and plan["offset"] == BNL_OFFSET
                    and plan["read_size"] == BNL_SIZE
                    and hashlib.sha256(expected).hexdigest() == BNL_PACKED
                    and plan["decoded_reference"]["sha256"] == BNL_DECODED
                    and decoded_ref.stat().st_size == BNL_LOGICAL_SIZE, "not the pinned BeNeLux p80 control")
    events = trace["events"]
    require(isinstance(events, list) and len(events) <= len(rules), "bad event list")
    seen, artifacts = {}, {run_log, reference}
    for index, (event, (kind, required_fields)) in enumerate(zip(events, rules)):
        shape(event, ("kind", "ordinal", "session", "success", *required_fields), kind)
        require(kind == event["kind"] and nat(event["ordinal"]) and event["ordinal"] == index + 1,
                "event order mismatch")
        require(trace["session"] == event["session"], "mixed cold sessions")
        require(event["success"] is True, "event did not record success")
        if kind == "service_created":
            require(event["service"] == "W32A" and nat(event["methods"]) and event["methods"] == 63
                    and token(event["api_set"]), "unexpected W32A creation")
        elif kind == "service_registered":
            require(nat(event["service_number"]) and event["service_number"] == 20
                    and event["api_set"] == seen["service_created"]["api_set"], "W32A registration mismatch")
        elif kind == "media_lock":
            require(token(event["volume"]), "missing locked native volume")
        elif kind == "open":
            require(handle_token(event["handle"])
                    and event["path"] == plan["path"], "open handle/path mismatch")
            volume = seen["media_lock"]["volume"] if rules == ORIGINAL else "ROM"
            require(event["volume"] == volume, "open volume mismatch")
        elif kind in ("seek", "read", "close"):
            require(event["handle"] == seen["open"]["handle"], "foreign handle")
            if kind != "close":
                require(nat(event["offset"]) and event["offset"] == plan["offset"], "wrong file offset")
            if kind == "seek":
                require(nat(event["position"]) and event["position"] == plan["offset"], "wrong reported seek position")
            if kind == "read":
                require(nat(event["requested"]) and nat(event["received"]) and
                        event["requested"] == event["received"] == len(expected), "short or mismatched native read")
                require(token(event["buffer"]), "missing native read buffer")
                got = artifact(trace_root, event["capture"], limit=1 << 20)
                require(not any(got.samefile(f) for f in artifacts) and got.read_bytes() == expected, "native and reference bytes differ or alias")
                artifacts.add(got)
        elif kind == "inflate":
            require(event["input"] == seen["read"]["capture"]["sha256"]
                    and event["input_buffer"] == seen["read"]["buffer"],
                    "inflate not linked to captured read")
            got = artifact(trace_root, event["output"], limit=1 << 20)
            require(not any(got.samefile(f) for f in (*artifacts, decoded_ref))
                    and nat(event["decoded"]) and event["decoded"] == decoded_ref.stat().st_size
                    and got.read_bytes() == decoded_ref.read_bytes(), "decoded bytes differ or alias")
        seen[kind] = event
    complete = len(events) == len(rules)
    require(trace["state"] == ("complete" if complete else "stopped"), "capture state inconsistent with event prefix")
    require(not complete or trace["scope"] != "blocked", "blocked capture cannot declare completion")
    if not complete:
        state = "pending_evidence"
    elif trace["scope"] == "synthetic":
        state = "synthetic_control_only"
    else:
        state = "requires_independent_review"
    return {"base": BASE, "stage": plan["stage"], "state": state, "release": "NO_GO",
            "events_checked": len(events), "first_missing_event": None if complete else rules[len(events)][0]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("trace", type=Path)
    p.add_argument("plan", type=Path)
    a = p.parse_args()
    try:
        result = assess(load(a.trace), a.trace.parent, load(a.plan), a.plan.parent)
    except (ValueError, OSError) as exc:
        p.exit(2, f"bad capture: {exc}\n")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
