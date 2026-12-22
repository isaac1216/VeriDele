"""Freeze paper E5, invoke the single-process native test and audit its records."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess

from harness.paths import OUTPUT, RUN_ID
from harness.public_init import sample, summarize_e5
from harness.e5.generate_cases import PATH, verify
from harness.e5.decision_results import sha, summarize

TEST = "v10::client::e5::paper_decisions"


def freeze(base):
    verify()
    meta = base / "metadata"
    manifest = meta / "E5_manifest.csv"
    with manifest.open("xb") as stream:
        stream.write(PATH.read_bytes())
    with (meta / "E5_generator.py").open("xb") as stream:
        stream.write(Path(__file__).with_name("generate_cases.py").read_bytes())
    for module in ("model", "plaintext"):
        with (meta / f"E5_{module}.py").open("xb") as stream:
            stream.write(Path(__file__).with_name(module + ".py").read_bytes())
    with (meta / "E5_manifest.sha256").open("x") as stream:
        stream.write(f"{sha(manifest)}  E5_manifest.csv\n")
    return sha(manifest)


def main():
    argparse.ArgumentParser().parse_args()
    if not RUN_ID:
        raise SystemExit("Use reproduce.sh --e5-only with a fresh output directory")
    execute(OUTPUT, TEST)
    summarize(OUTPUT)
    summarize_e5(OUTPUT)


def execute(base, test):
    out = base / "raw/decisions"
    out.mkdir(mode=0o700)
    execution = dict(started=datetime.now(timezone.utc).isoformat(), returncode=None)
    try:
        execution["manifest"] = freeze(base)
        proc = subprocess.run(
            [
                "cargo",
                "test",
                "--offline",
                "--release",
                "--locked",
                "-p",
                "veridele_crypto",
                "--features",
                "measure",
                "--lib",
                test,
                "--",
                "--exact",
                "--ignored",
                "--test-threads=1",
            ],
            cwd=PATH.parents[2],
            env=dict(os.environ, VD_E5_BASE=str(base)),
        )
        execution["returncode"] = proc.returncode
        pid, ns = map(int, (out / "initialization.ns").read_text().split())
        event = sample("E5", 1, "VeriDele", None, ns)
        event["pid"] = pid
        (out / "init-1.json").write_text(json.dumps([event]))
    except (OSError, ValueError) as exc:
        execution["error"] = str(exc)
    finally:
        execution["ended"] = datetime.now(timezone.utc).isoformat()
        execution["hashes"] = {
            p.relative_to(base).as_posix(): sha(p)
            for p in sorted([*out.rglob("*"), out.parent / "decisions-final.csv"])
            if p.is_file()
        }
        (out / "execution.json").write_text(json.dumps(execution, indent=2))


if __name__ == "__main__":
    main()
