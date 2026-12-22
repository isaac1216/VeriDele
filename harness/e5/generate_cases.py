"""Generate synthetic test cases for E5."""

import argparse
import csv
from collections import Counter
import hashlib
import io
from pathlib import Path

from harness.config import load
from harness.e5.model import predict
from harness.e5.plaintext import vec

C = load("e5")
PATH = Path(__file__).resolve().parents[2] / "inputs/e5/cases.csv"
GROUPS = "ABCDE"
CONTROL_COUNTS = dict(A=30, B=24, C=44, D=36, E=26)
NOW = C["clock"]
EXP = NOW + C["expiry_offset"]
GRID = dict(
    A=[3] * 10,
    B=[2, 2, 3, 3] + [2] * 7,
    C=[3, 6] + [3] * 8 + [4, 3, 4],
    D=[3] * 12,
    E=[2] * 6 + [3, 3] + [2] * 4,
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def scenario(s, p):
    k = C["depths"][p % 3]
    l, f, d, roots, split = 1, 1, 1, 1, 1
    if s.startswith("B"):
        l = {"B1": [1, 4], "B3": [2, 4, 8], "B4": [2, 3, 8], "B7": [3, 5]}.get(
            s, [2, 4]
        )[p]
    if s in ("A10", "E11", "E12"):
        l = [2, 4, 8][p]
    if s in ("A5", "B9", "D3", "D4", "D5", "D6", "D8", "D9", "E5", "E6"):
        f = 2
    if s in ("A6", "B10", "C10", "D10", "E3", "E10"):
        d = f = 2
    if s in ("C3", "C4", "C5", "C6", "C9", "C13"):
        f = [2, 4, 8, 3][p]
    if s == "E9":
        roots = 2
    if s == "C4":
        split = 2
    if s == "C5":
        k, split = 8, 3 + p
    if s in ("D3", "D4", "D5", "D9", "E5", "E6"):
        split = k - 1
    j = f * roots - 1

    def v(a):
        return vec(a if isinstance(a, list) else [a] * l)

    def call(i=j, t=1, value=0):
        return f"call/{i}/{t}/{v(value)}"

    prefix = []
    quotas = [16] * (f * roots)
    q = 16 * (f // d)
    pos = dict(
        n=C["n"],
        k=k,
        l=l,
        f=f,
        domains=d,
        roots=roots,
        split=split,
        leaf=j,
        destination=j % d,
        restrict=0,
        tools=C["tools"],
        leaf_tools=C["tools"],
        upper=C["upper"],
        leaf_upper=C["upper"],
        expiry=EXP,
        depth=k - 1,
        block=C["block"],
        max_quota=C["max_quota"],
        freshness=C["freshness"],
        tool=1,
        values=v(0),
        unused_tool=127,
        ts=NOW,
        now=NOW,
        commit=NOW,
        trusted=1,
        mode="normal",
        gap=0,
        collision=0,
        ack="match",
        tool_error=0,
        retain=0,
        slot=0,
    )
    neg, extra = {}, []
    if s == "A1":
        pos["tool"] = 3
        neg["tool"] = 4
    elif s in ("A2", "A3"):
        pos.update(
            tool=3, tools=4 if s == "A2" else 3, leaf_tools=4 if s == "A2" else 3
        )
        pos["restrict"] = k // 2 if s == "A3" else 0
        pos["tool"] = pos["tools"] - 1
        neg.update(tool=pos["tools"], leaf_tools=pos["tools"] + 1)
        if s == "A2":
            pos["values"] = v(1)
    elif s == "A4":
        prefix = [call()] * (1, 7, 8)[p]
        neg["mode"] = "extra_tool"
    elif s in ("A5", "A6"):
        prefix = [call(0), call(j, 2)]
        neg["mode"] = "missing_tool"
    elif s == "A7":
        pos.update(ts=EXP, now=EXP, commit=EXP)
        neg["ts"] = EXP + 1
    elif s == "A8":
        pos["ts"] = NOW - 60
        neg["ts"] = NOW - 61
        extra.append(dict(ts=NOW + 61))
    elif s == "A9":
        prefix = [call()] * [0, 1, 8][p]
        pos["commit"] = NOW + 60
        neg["commit"] = NOW + 61
    elif s == "A10" or s == "B8":
        pos.update(tool=2, unused_tool=2, values=v([1] * (l - 1) + [0]))
        neg["values"] = v(1)
        if s == "B8":
            prefix = [call(j, 2, [1] * (l - 1) + [0])]
    elif s == "B1":
        neg["mode"] = "extra_mask"
    elif s in ("B2", "B3", "B7", "B11"):
        pos["values"] = v(10)
        if s == "B3":
            prefix = [call(j, 1, 5)]
        if s == "B11":
            pos["values"] = v([10] + [1] * (l - 1))
        vals = [10] * l
        vals[-1 if s == "B3" else 0] = 11
        neg["values"] = v(vals)
        if s == "B3":
            extra.append(dict(values=v(11)))
        if s == "B11":
            neg["leaf_upper"] = 11
    elif s in ("B4", "B5", "B6"):
        prefix = [call(j, 1, 5)] * (8 if s == "B6" else 1)
        if s == "B5":
            pos["values"] = v(5 - p)
            neg["mode"] = "extra_mask"
        else:
            pos.update(values=v([6] + [4] * (l - 1)), tool=2 if s == "B6" else 1)
            neg["mode"] = "missing_mask"
    elif s in ("B9", "B10"):
        prefix = [call(0, 1, 9)]
        pos["values"] = v(6)
        neg["mode"] = "missing_mask"
    elif s in ("C1", "C2", "C7", "C8"):
        limit = {
            "C1": [8, 16, 24],
            "C2": [1, 7, 9, 15, 17, 23],
            "C7": [9, 10, 11],
            "C8": [2, 4, 6],
        }[s][p]
        quotas = [limit]
        q = 32 if s in ("C7", "C8") else limit
        split = pos["split"] = k - 1 if s in ("C7", "C8") else 1
        prefix = [call()] * (limit - 1)
        neg["prefix"] = ";".join(prefix + [call()])
    elif s in ("C3", "C4", "C5", "C6", "C13"):
        # The target's first eight calls are disjoint. Only its second block overlaps.
        quotas = [8] * f
        q = 8 * f + (8 if s in ("C6", "C13") else 0)
        prefix = [call(i) for _ in range(7) for i in range(f)] + [
            call(i) for i in range(j)
        ]
        if s == "C13":
            prefix.append("sub/0")
        neg.update(
            collision=1,
            quotas=vec(quotas[:-1] + [16]),
            prefix=";".join(prefix + [call()]),
        )
        extra.append(dict(neg, ts=NOW - 61))
    elif s == "C9":
        prefix = [call(i) for _ in range(8) for i in range(f)]
        neg["gap"] = 1
    elif s == "C10":
        quotas = [8, 8]
        q = 8
        prefix = [call(0)] * 8 + [call()] * 7
        neg["prefix"] = ";".join(prefix + [call()])
    elif s == "C11":
        prefix = [call()] * (1, 3, 7, 9)[p]
        pos["tool"] = 2
        pos["values"] = v(1)
        pos["slot"] = [0, 2, k - 1, 1][p]
        neg["mode"] = "slot"
    elif s in ("C12", "D11"):
        prefix = [call()] * (1, 7, 8)[p]
        pos["values"] = v(5 if s == "C12" else 7)
        neg["mode"] = "race" if s == "C12" else "cut"
    elif s.startswith("D"):
        rev = f"sub/{j}"
        if s == "D1":
            pos["tool"] = 2
            neg["prefix"] = "root/0"
        elif s in ("D2", "D7"):
            prefix = [call()] * (1, 7, 8)[p]
            pos["tool"] = 2 if s == "D2" else 3
            neg["prefix"] = ";".join(prefix + ["root/0"] * (2 if s == "D7" else 1))
        elif s in ("D3", "D6"):
            prefix = [call(0), call()]
            neg["prefix"] = ";".join(prefix + [rev])
            if s == "D6":
                neg["prefix"] += ";" + rev
        elif s == "D4":
            prefix = [call(0)]
            neg["prefix"] = ";".join(prefix + [rev, rev])
        elif s == "D5":
            prefix = [call(0), "sub/0"]
            neg["prefix"] = ";".join(prefix + [rev])
        elif s == "D8":
            prefix = [rev, call(0), "mismatch/0", "badroot/0"]
            neg["prefix"] = ";".join(prefix + ["root/0"])
        elif s == "D9":
            pos["max_quota"] = 32
            prefix = [call(0)] + [f"reserve/0/{i}" for i in range(32)] + [rev]
            neg["prefix"] = ";".join(prefix[:-2] + [rev])
        elif s == "D10":
            prefix = [call(0), call(), "root/0", "probe/0"]
            neg["prefix"] = ";".join(prefix + ["root/1"])
        elif s == "D12":
            prefix = [call()]
            pos.update(ts=EXP, now=EXP + 60, commit=EXP + 60, retain=1)
            neg["prefix"] = ";".join(prefix + ["root/0"])
        if s in ("D2", "D3", "D4", "D5", "D6", "D7", "D10"):
            extra.append(
                dict(neg, gap=1) if s not in ("D4", "D5") else dict(neg, ts=NOW - 61)
            )
    elif s == "E1":
        pos["values"] = v(3)
        neg["trusted"] = 0
    elif s == "E2":
        pos["values"] = v(4)
        neg["depth"] = k - 2
        extra.append(dict(mode="expiry_order"))
    elif s in ("E3", "E10"):
        if s == "E10":
            prefix = [call(0)]
        neg["destination"] = 0
    elif s == "E4":
        pos["values"] = v(5)
        neg["mode"] = "signature"
        extra.append(dict(mode="hop_signature"))
    elif s in ("E5", "E6"):
        prefix = [call(0)]
        if s == "E5":
            q += 8
        else:
            pos["tool"] = 2
        neg["mode"] = "role" if s == "E5" else "prefix_root"
    elif s in ("E7", "E8"):
        prefix = [call(j, 1, 2 if s == "E7" else 3)]
        if s == "E8":
            pos["values"] = v(3)
        neg["mode"] = "register" if s == "E7" else "repeat"
        if s == "E8":
            extra.append(dict(gap=1))
    elif s == "E9":
        prefix = [call(0), "root/0"]
        neg["prefix"] = ";".join(prefix + ["root/1"])
    elif s in ("E11", "E12"):
        pos["values"] = v(1 if s == "E11" else 2)
        prefix = [call(j, 1, 1 if s == "E11" else 2)]
        if s == "E11":
            pos["ack"] = ("lost", "wrong")[p]
        else:
            pos["tool_error"] = 1
        effect = pos["ack"] if s == "E11" else "error"
        neg.update(
            mode="repeat", ack="match", tool_error=0, prefix=prefix[0] + "/" + effect
        )
    else:
        raise ValueError(s)
    trunk = [q + (8 if s in ("C4", "C5") else 0)] * (split - 1) + [q]
    if s == "C7":
        trunk = [32] + [24] * (split - 2) + [16]
    pos.update(quotas=vec(quotas), trunk=vec(trunk), prefix=";".join(prefix) or "-")
    return pos, [neg, *extra]


def cases():
    for g, sizes in GRID.items():
        for i, m in enumerate(sizes, 1):
            scene = f"{g}{i}"
            for p in range(m):
                key = f"{scene}-{p+1}"
                pos, changes = scenario(scene, p)
                for a, change in enumerate([{}, *changes]):
                    row = dict(pos, **change)
                    result = predict(row)
                    if (result["expected"] == "accept") != (a == 0):
                        raise ValueError((key, a, result))
                    yield dict(
                        case_id=f"{key}-{a}",
                        scene="E5/" + scene,
                        control_id=key + "-0",
                        seed=int(digest(key.encode())[:14], 16),
                        **row,
                        **result,
                        input_sha=digest(repr(row).encode()),
                    )


def validate(rows):
    if len({x["case_id"] for x in rows}) != len(rows):
        raise ValueError("duplicate ID")
    if len({x["input_sha"] for x in rows}) != len(rows):
        raise ValueError("duplicate stimulus")
    controls = {x["case_id"]: x for x in rows if x["kind"] == "control"}
    if Counter(x["scene"][3] for x in controls.values()) != CONTROL_COUNTS:
        raise ValueError("control inventory")
    if set(controls) != {x["control_id"] for x in rows if x["kind"] != "control"}:
        raise ValueError("unpaired control")
    for x in rows:
        if (
            x["k"] not in C["depths"]
            or x["l"] not in C["dimensions"]
            or (x["f"] != 1 and x["f"] not in C["branches"])
        ):
            raise ValueError("unplanned input geometry")
        if (
            x["control_id"] not in controls
            or x["scene"] != controls[x["control_id"]]["scene"]
            or x["seed"] != controls[x["control_id"]]["seed"]
        ):
            raise ValueError("orphan")
        if any(x[k] != v for k, v in predict(x).items()):
            raise ValueError("oracle drift")
    return rows


def render():
    rows = validate(list(cases()))
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return out.getvalue().encode()


def verify():
    data = render()
    if PATH.read_bytes() != data:
        raise ValueError("E5 manifest drift")
    return list(cases())


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--write", action="store_true")
    if cli.parse_args().write:
        PATH.write_bytes(render())
    rows = verify()
    print(len(rows), Counter((r["scene"][3], r["kind"]) for r in rows))
