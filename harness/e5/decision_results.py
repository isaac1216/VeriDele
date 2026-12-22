"""Verify frozen E5 identities, evidence continuity and independent verdicts."""

from collections import Counter
import csv
import json
import re
from pathlib import Path
from harness.e5.generate_cases import GROUPS, PATH, digest, verify


def sha(path):
    return digest(path.read_bytes())


def evidence(out, row, step, prev):
    name = f"snapshots/{row['case_id']}-{step}.txt"
    if row["evidence"] != name:
        raise ValueError("unexpected evidence location")
    text = (out / name).read_text(encoding="utf8")
    before, rest = text.split("[after]\n")
    after, rest = rest.split("[expected]\n")
    expected, details = rest.split("[evidence]\n")
    if not before.startswith("[before]\n") or not details.strip():
        raise ValueError("missing state record")
    before = before[len("[before]\n") :]
    for field, value in [
        ("before", before),
        ("after", after),
        ("expected_state", expected),
    ]:
        if digest(value.encode()) != row[field]:
            raise ValueError("invalid snapshot digest")
    if row["before"] != prev:
        raise ValueError("history discontinuity")

    def other_domains(s):
        return [
            line for line in s.splitlines() if not line.startswith(f"V{row['domain']}/")
        ]

    return (
        other_domains(before) == other_domains(after)
        and after == expected
        and row["state_ok"] == "1"
        and (row["actual"] != "reject" or before == after)
    ), details


RECEIPTS = (
    "Ok",
    "AlreadyRevoked",
    "ParentUnregistered",
    "BadSignature",
    "ParentMismatch",
    "CapExceeded",
    "InvalidContext",
)


def check_step(x, op, code, p, details, packets):
    action, *args = op.split("/")
    domain = int(args[0]) % x["domains"] if args else x["destination"]
    accepted = code in ("-", "Ok", "AlreadyRevoked")
    req = p["request_id"]
    if (
        p["operation"] != op
        or p["reason_code"] != code
        or p["actual"] != ("accept" if accepted else "reject")
        or p["domain"] != str(domain)
        or not re.fullmatch("[0-9a-f]{64}", req)
    ):
        raise ValueError("prefix mismatch")
    if action in ("call", "probe", "race"):
        if not details.startswith(op + " "):
            raise ValueError("missing call evidence")
        return
    suffix = f"{int(accepted):02x}{RECEIPTS.index(code):02x}"
    # Both domains receive exactly the same root revocation packet.
    tag = f"root-{int(args[0]) // x['f']}" if action == "root" else op
    if (
        details.strip() != f"{op} receipt={req}{suffix}"
        or packets.setdefault(tag, req) != req
    ):
        raise ValueError("receipt mismatch")


def summarize(base):
    return _audit(base, verify())


def smoke_cases(rows):
    controls = {}
    for row in rows:
        if row["kind"] == "control":
            controls.setdefault(row["scene"], row["case_id"])
    selection = [x for x in rows if x["control_id"] == controls[x["scene"]]]
    if not 0 < len(selection) < len(rows) or not any(x["domains"] > 1 for x in selection):
        raise ValueError("invalid smoke subset")
    return selection


def summarize_smoke(base):
    return _audit(base, smoke_cases(verify()), smoke=True)


def _audit(base, rows, smoke=False):
    out = base / "raw/decisions"
    meta = base / "metadata"
    dest = base / "summary"
    dest.mkdir(exist_ok=True)
    errors = {
        k: []
        for k in (
            "prefix_errors",
            "incomplete",
            "missing",
            "duplicates",
            "unknown",
            "condition_errors",
            "reason_errors",
            "evidence_errors",
            "receipt_errors",
            "exceptions",
            "state_errors",
            "false_accept",
            "false_reject",
        )
    }
    execution = {}
    specs = {x["case_id"]: x for x in rows}
    manifest = sha(PATH)
    try:
        execution = json.loads((out / "execution.json").read_text())
        if execution.get("returncode") != 0 or "error" in execution:
            errors["exceptions"].append("native process failed")
        if (
            execution.get("manifest") != manifest
            or sha(meta / "E5_manifest.csv") != manifest
            or (meta / "E5_manifest.sha256").read_text()
            != f"{manifest}  E5_manifest.csv\n"
            or any(
                sha(meta / f"E5_{name}.py")
                != sha(Path(__file__).with_name(name + ".py"))
                for name in ("model", "plaintext")
            )
            or sha(meta / "E5_generator.py")
            != sha(Path(__file__).with_name("generate_cases.py"))
        ):
            errors["exceptions"].append("manifest mismatch")
        hashes = execution["hashes"]
        files = [
            out.parent / "decisions-final.csv",
            out / "client.csv",
            out / "retention.csv",
            out / "prefix.csv",
            out / "init-1.json",
            out / "initialization.ns",
            *(out / "snapshots").glob("*.txt"),
        ]
        if set(hashes) != {p.relative_to(base).as_posix() for p in files}:
            errors["evidence_errors"].append("inventory")
        for p in files:
            if not p.is_file() or hashes.get(p.relative_to(base).as_posix()) != sha(p):
                errors["evidence_errors"].append(p.name)
        pid, ns = map(int, (out / "initialization.ns").read_text().split())
        [event] = json.loads((out / "init-1.json").read_text())
        if ns <= 0 or pid != event["pid"] or ns != event["init_ns"]:
            errors["exceptions"].append("initialization")
    except (OSError, KeyError, ValueError, TypeError) as exc:
        errors["exceptions"].append(str(exc))

    def read(path):
        try:
            with path.open(encoding="utf8", newline="") as stream:
                return list(csv.DictReader(stream, strict=True))
        except (OSError, csv.Error, ValueError) as exc:
            errors["exceptions"].append(str(exc))
            return []

    def index(records, prefix=False):
        result = {}
        for row in records:
            key = row.get("case_id")
            if key not in specs:
                errors["unknown"].append(key)
                continue
            if prefix:
                try:
                    step = int(row["step"])
                    if not 1 <= step <= specs[key]["prefix_steps"]:
                        raise ValueError(key)
                except (KeyError, ValueError, TypeError):
                    errors["prefix_errors"].append(key)
                    continue
                key = (key, step)
            if key in result:
                errors["duplicates"].append(key)
            result[key] = row
        return result

    targets = index(read(out.parent / "decisions-final.csv"))
    prefixes = index(read(out / "prefix.csv"), True)
    clients = index(read(out / "client.csv"))
    retention = index(read(out / "retention.csv"))
    if set(retention) != {k for k, x in specs.items() if x["retain"]}:
        errors["evidence_errors"].append("retention")
    for key, row in clients.items():
        if row.get("reject_at") != "client" or not row.get("reason_code"):
            errors["exceptions"].append("client " + key)
    decisions = {}
    for key, x in specs.items():
        prev = digest(b"")
        good = True
        if key not in targets:
            errors["missing"].append(key)
        ops = [] if x["prefix"] == "-" else x["prefix"].split(";")
        if x["mode"] in ("race", "cut"):
            ops.append(x["mode"])
        packets = {}
        for step, op in enumerate(ops, 1):
            try:
                code = x["receipts"].split(":")[step - 1]
                p = prefixes[key, step]
                same, details = evidence(out, p, step, prev)
                if not same or (p["before"] != p["after"]) != (code in ("-", "Ok")):
                    errors["state_errors"].append(key)
                    raise ValueError("prefix state")
                try:
                    check_step(x, op, code, p, details, packets)
                except ValueError as exc:
                    if str(exc) == "receipt mismatch":
                        errors["receipt_errors"].append(key)
                    raise
                prev = p["after"]
            except (KeyError, OSError, ValueError, TypeError, IndexError):
                errors["prefix_errors"].append([key, step])
                good = False
                break
        if key not in targets or not good:
            errors["incomplete"].append(key)
            continue
        row = targets[key]
        if any(
            row.get(field) != x[field] for field in ("control_id", "kind", "violations")
        ):
            errors["condition_errors"].append(key)
        actual = row.get("actual")
        reject = actual == "reject"
        if actual not in ("accept", "reject") or row.get("reject_at") != (
            "V" if reject else ""
        ):
            errors["incomplete"].append(key)
            continue
        decisions[key] = actual
        if actual != x["expected"]:
            errors["false_reject" if reject else "false_accept"].append(key)
        if row.get("reason_code") not in (x["reasons"].split(":") if reject else [""]):
            errors["reason_errors"].append(key)
        try:
            same, details = evidence(out, row, 0, prev)
            if x["retain"]:
                r = retention[key]
                endpoint = x["expiry"] + x["freshness"]
                if (
                    r["endpoint"] != str(endpoint)
                    or r["late"] != str(endpoint + 1)
                    or not re.fullmatch("[0-9a-f]{64}0006", r["receipt"])
                    or r["before"] != row["after"]
                    or r["after_revoke"] != row["after"]
                    or r["after_prune"] != digest(b"")
                ):
                    same = False
            if not same or row["delta"] != x["delta"]:
                errors["state_errors"].append(key)
            if (
                row["counts"] != x["counts"]
                or row["path_used"] != x["path_used"]
                or row["forwards"] != ("0" if reject else "1")
                or row["confirmation"] != ("-" if reject else x["ack"])
                or row["tool_result"]
                != ("-" if reject else "error" if x["tool_error"] else "ok")
            ):
                if key not in errors["state_errors"]:
                    errors["state_errors"].append(key)
            if (
                not details.startswith("input=" + x["input_sha"] + " ")
                or not re.fullmatch("[0-9a-f]{64}", row["wire_sha"])
                or row["domain"] != str(x["destination"])
                or (
                    x["mode"] == "race"
                    and row["wire_sha"] != prefixes[key, len(ops)]["request_id"]
                )
                or (
                    x["mode"] == "repeat"
                    and row["wire_sha"] != prefixes[key, 1]["request_id"]
                )
                or row["seq"] != str(x["seq"])
                or row["mask"] != str(x["claimed"])
                or (x["collision"] and row["conflicts"] != str(x["split"]))
            ):
                errors["evidence_errors"].append(key)
        except (OSError, ValueError, KeyError, TypeError):
            errors["evidence_errors"].append(key)

    totals = Counter(decisions.values())
    kinds = ("control", "single", "combined")
    fields = ["Valid", "Invalid", "False Accept", "False Reject", "State Violation"]

    def metrics(keys):
        seen = Counter(decisions[k] for k in keys if k in decisions)
        complete = seen.total() == len(keys)
        fa, fr, state = (
            len(keys.intersection(errors[e]))
            for e in ("false_accept", "false_reject", "state_errors")
        )
        valid = sum(specs[k]["expected"] == "accept" for k in keys)
        return [
            valid,
            len(keys) - valid,
            fa if complete else "NA",
            fr if complete else "NA",
            state if complete and not errors["evidence_errors"] else "NA",
        ]

    with (dest / "E5.csv").open("w", encoding="utf-8-sig", newline="") as f, (
        dest / "E5_conditions.csv"
    ).open("w", encoding="utf-8-sig", newline="") as detail:
        w = csv.writer(f)
        by_kind = csv.writer(detail)
        w.writerow(["Test Category", *fields])
        by_kind.writerow(["Test Category", "Kind", *fields])
        for group in [*GROUPS, ""]:
            keys = {k for k, x in specs.items() if x["scene"][3:].startswith(group)}
            w.writerow([group or "Total", *metrics(keys)])
            for kind in kinds:
                subset = {k for k in keys if specs[k]["kind"] == kind}
                by_kind.writerow([group or "Total", kind, *metrics(subset)])
    stats = dict(
        cases=len(rows),
        valid=sum(x["kind"] == "control" for x in rows),
        invalid=sum(x["kind"] != "control" for x in rows),
        multi_domain=sum(x["domains"] > 1 for x in rows),
        formal=len(decisions),
        accept=totals["accept"],
        reject=totals["reject"],
        false_accept=len(errors["false_accept"]),
        false_reject=len(errors["false_reject"]),
        prefix_calls=sum(
            (r.get("operation") or "").startswith("call/") for r in prefixes.values()
        ),
        state_errors=len(errors["state_errors"]),
    )
    if smoke:
        stats["smoke_targets"] = stats.pop("formal")
    status = dict(
        **stats,
        planned_by_kind=Counter(x["kind"] for x in rows),
        status="FAIL" if any(errors.values()) else "PASS",
        manifest_sha256=manifest,
        errors=errors,
        execution=execution,
        client_functional={"abandoned": len(clients)},
    )
    (dest / "E5_status.json").write_text(json.dumps(status, indent=2), encoding="utf8")
    if status["status"] != "PASS":
        raise RuntimeError("E5 failed. See summary/E5_status.json and raw/decisions/")
    return stats
