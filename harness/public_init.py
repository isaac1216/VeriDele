"""Cold starts used by the experiments. Five performance blocks, one start for E5."""

import csv
import json
import os
import time
from datetime import datetime, timezone

from harness.config import DEFAULT

BLOCKS = range(1, DEFAULT["blocks"] + 1)
PER_BLOCK = DEFAULT["measured"]
ROUNDS = len(BLOCKS) * PER_BLOCK
SCOPES = {
    "CapAgent": "issuer-key",
    "DAC": "set-commitment+catalog+issuer-key+prepared-issuer",
    "FDAAC-CR": "PPGen+RA+empty-accumulator+generator-tables+affine-bases+issuer-key+prepared-issuer",
}


def rounds(block):
    if block not in BLOCKS:
        raise ValueError(block)
    return range(1 + (block - 1) * PER_BLOCK, 1 + block * PER_BLOCK)


def blocks(exp):
    return (1,) if exp == "E5" else BLOCKS


def scope(experiment, scheme):
    if experiment == "E4" and scheme == "VeriDele":
        return "BP+SV-Agg+SV32+issuer-key+4-domain-rules"
    if experiment in ("E1", "E2") and scheme == "VeriDele":
        return "BP+SV-Agg+SV32+issuer-key+domain-rules"
    return "BP+SV-Agg+SV32-public" if experiment == "E5" else SCOPES[scheme]


def sample(experiment, block, scheme, n, elapsed_ns):
    if block not in blocks(experiment):
        raise ValueError(block)
    if not isinstance(elapsed_ns, int) or elapsed_ns <= 0:
        raise ValueError("Missing cold start")
    return dict(
        experiment=experiment,
        block=block,
        scheme=scheme,
        N=n,
        scope=scope(experiment, scheme),
        init_ns=elapsed_ns,
        pid=os.getpid(),
        recorded_utc=datetime.now(timezone.utc).isoformat(),
        first_round=rounds(block).start,
        last_round=1 if experiment == "E5" else rounds(block).stop - 1,
    )


def timed(experiment, block, scheme, n, fn):
    start = time.perf_counter_ns()
    status = fn()
    ns = time.perf_counter_ns() - start
    if status != 0:
        raise RuntimeError((experiment, scheme, status))
    return sample(experiment, block, scheme, n, ns)


def check(samples, exp, block, expected):
    actual = []
    for row in samples:
        pair = row["scheme"], row["N"]
        template = sample(exp, block, *pair, row["init_ns"])
        if any(
            row[k] != template[k] for k in template if k not in ("pid", "recorded_utc")
        ):
            raise ValueError(("mismatched initialization", row))
        actual.append(pair)
    if sorted(actual) != sorted(expected):
        raise ValueError(
            ("missing or duplicate initialization", exp, block, actual, expected)
        )


def summarize_e5(base):
    """E5 only measures one public initialization in its native process."""
    rows = json.loads((base / "raw/decisions/init-1.json").read_text())
    check(rows, "E5", 1, [("VeriDele", None)])
    [record] = rows
    ms = record["init_ns"] / 1e6
    data = dict(
        experiment="E5",
        scheme="VeriDele",
        N=None,
        scope=record["scope"],
        metric_name="Initialization",
        samples=1,
        mean_ms=ms,
        median_ms=ms,
        sd_ms=None,
        block_1_ms=ms,
    )
    with (base / "summary/E5_init.csv").open(
        "w", encoding="utf-8-sig", newline=""
    ) as stream:
        writer = csv.DictWriter(stream, fieldnames=data.keys())
        writer.writeheader()
        writer.writerow(data)
