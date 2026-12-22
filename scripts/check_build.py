"""Validate the commands actually executed for the measured libraries."""
from hashlib import sha256
import json
import os
import platform
from pathlib import Path
import subprocess
import sys

log = Path(os.environ["VD_COMPILE_LOG"])
artifacts = log.parent / "binaries.sha256"
cfg = ["opt-level=3", "target-cpu=native", "codegen-units=1"]
libraries = ["veridele_crypto", "pairing_ffi"]
dependencies = ["dac", "fdaac", "state_backend", "delegatable_credentials",
                "ark_bls12_381", "ark_ec", "ark_ff", "ark_serialize",
                "curve25519_dalek", "bulletproofs"]


def check_features(crate, argv):
    # --check-cfg lists available features, including disabled ones.
    active = {arg.removeprefix("--cfg=") for i, arg in enumerate(argv)
              if arg.startswith("--cfg=") or (i and argv[i-1] == "--cfg")}
    blocked = {'feature="parallel"', 'feature="rayon"'}
    if crate == "ark_bls12_381":
        # Only ark-ff exposes the asm feature in this locked dependency set.
        blocked.add('feature="asm"')
    if active & blocked:
        raise SystemExit(f"{crate}: unexpected features {sorted(active & blocked)}")
    if crate == "delegatable_credentials" and 'feature="std"' not in active:
        raise SystemExit("Dock DAC requires std for this benchmark")
    if crate == "ark_ff" and 'feature="asm"' not in active:
        raise SystemExit("DAC and FDAAC-CR require ark-ff/asm for this benchmark")
    if crate == "curve25519_dalek" and platform.machine() == "x86_64":
        if 'curve25519_dalek_backend="simd"' not in active:
            raise SystemExit("Expected dalek's default SIMD backend on x86_64")


def check_rust(phase, crates):
    for crate in crates:
        path = log / phase / (crate + ".json")
        argv = json.loads(path.read_text())["argv"]
        check_features(crate, argv)
        options = [argv[i+1] for i, arg in enumerate(argv) if arg == "-C"]
        options.extend(arg[2:] for arg in argv if arg.startswith("-C") and len(arg) > 2)
        final = crate in libraries
        required = cfg + (["lto=thin"] if final else ["linker-plugin-lto"])
        for flag in required:
            matching = [s for s in options if s.split("=")[0] == flag.split("=")[0]]
            if not matching or matching[-1] != flag:
                raise SystemExit(f"{path}: expected {flag}, got {matching}")
        if final and ("cdylib" not in argv or "rlib" in argv):
            raise SystemExit(f"{path}: expected a standalone cdylib")
        print(phase, crate, *required)


def check_release():
    check_rust("release", libraries + dependencies)
    gcc = json.loads((log / "capagent.json").read_text())
    for flag in ("-O3", "-march=native", "-flto"):
        if flag not in gcc["argv"]:
            raise SystemExit(f"CapAgent missing {flag}")
    print("CapAgent -O3 -march=native -flto")
    binaries = [Path(".local/target/release") / f"lib{name}.so" for name in libraries]
    binaries.append(Path(".local/build/capagent/libcapagent.so"))
    with artifacts.open("x") as stream:
        for path in binaries:
            print(sha256(path.read_bytes()).hexdigest(), str(path), sep="  ", file=stream)
    (log / "rust-target.txt").write_text(subprocess.check_output(
        ["rustc", "--print", "cfg", "-C", "target-cpu=native"], text=True))


if __name__ == "__main__":
    if sys.argv[1:] == ["--e3"]:
        check_rust("release", ["veridele_crypto", "curve25519_dalek", "bulletproofs"])
        argv = json.loads((log / "release/veridele_crypto.json").read_text())["argv"]
        if not all(any(arg == "--cfg=feature=" + json.dumps(f) or
                       (arg == "feature=" + json.dumps(f) and i and argv[i-1] == "--cfg")
                       for i, arg in enumerate(argv)) for f in ("e3", "measure")):
            raise SystemExit("Expected the paper E3 measurement feature")
        lib = Path(".local/target/release/libveridele_crypto.so")
        with artifacts.open("x") as stream:
            print(sha256(lib.read_bytes()).hexdigest(), str(lib), sep="  ", file=stream)
    elif sys.argv[1:]:
        raise SystemExit("Usage: check_build.py [--e3]")
    else:
        check_release()
    subprocess.run(["sha256sum", "-c", artifacts], check=True)
