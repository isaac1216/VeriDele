"""Verify experiment inputs and completed E1-E5 runs."""

from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify(label, manifest, base):
    lines = manifest.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise ValueError(f"Empty manifest: {label}")
    for line in lines:
        expected, name = line.split("  ", 1)
        path = base / name
        if sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"SHA-256 mismatch: {path}")
    print(f"{label}: {len(lines)} OK")


def main():
    verify("Inputs", ROOT / "inputs/SHA256SUMS", ROOT)
    for run in sorted((ROOT / "results").glob("paper-e[1-5]/*")):
        if not run.is_dir():
            continue
        manifest = run / "metadata/output.sha256"
        if manifest.is_file():
            verify(f"{run.parent.name}/{run.name}", manifest, run)
        else:
            print(f"Skipping {run}: no output manifest.")


if __name__ == "__main__":
    main()
