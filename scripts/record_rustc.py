#!/usr/bin/env python3
"""Cargo wrapper: persist argv for the timed stack and execute rustc unmodified."""
import json
import os
from pathlib import Path
import sys

argv = sys.argv[1:]
if "--crate-name" in argv and any(x.startswith("--emit") for x in argv):
    name = argv[argv.index("--crate-name") + 1]
    if name in {
        "veridele_crypto", "curve25519_dalek", "bulletproofs", "pairing_ffi",
        "dac", "fdaac", "state_backend", "delegatable_credentials", "ark_bls12_381",
        "ark_ec", "ark_ff", "ark_serialize",
    }:
        phase = os.environ.get("VD_COMPILE_PHASE", "release")
        folder = Path(os.environ["VD_COMPILE_LOG"]) / phase
        folder.mkdir(exist_ok=True, parents=True)
        record = dict(crate=name, cwd=os.getcwd(), argv=argv)
        path = folder / (name + ("-test" if "--test" in argv else "") + ".json")
        path.write_text(json.dumps(record, indent=2) + "\n")
os.execvp(argv[0], argv)
