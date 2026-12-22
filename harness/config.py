from pathlib import Path

try:
    import tomllib
except ImportError:
    import tomli as tomllib

DIRECTORY = Path(__file__).resolve().parents[1] / "configs"


def load(name):
    with (DIRECTORY / (name + ".toml")).open("rb") as stream:
        return tomllib.load(stream)


DEFAULT = load("default")
