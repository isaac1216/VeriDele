"""Cache only the CapAgent sources used by the benchmark."""
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[3]
REV = "b335d83cfb7e5ad069062d13386f9fa710cd31d6"
URL = f"https://raw.githubusercontent.com/Yan-ice/CapAgent/{REV}"
MANIFEST = Path(__file__).resolve().parents[1] / "upstream.sha256"


def main():
    cache = ROOT / ".local/capagent"
    for line in MANIFEST.read_text().splitlines():
        digest, name = line.split("  ", 1)
        path = (ROOT / name).resolve()
        relative = path.relative_to(cache).as_posix()
        if path.is_file() and sha256(path.read_bytes()).hexdigest() == digest:
            continue
        with urlopen(f"{URL}/{relative}", timeout=30) as response:
            data = response.read()
        if sha256(data).hexdigest() != digest:
            raise SystemExit(f"CapAgent checksum mismatch for {relative}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


if __name__ == "__main__":
    main()
