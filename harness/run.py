"""Command-line runner for the VeriDele experiment suite."""

import argparse
from datetime import date
import json
import os
from pathlib import Path
import subprocess

from harness.config import DEFAULT, DIRECTORY
from harness.paths import EXPERIMENTS, PROJECT, destination

# Run the authorization checks before starting any performance measurements.
BATCH = ("e5", "e1", "e2", "e3", "e4")


def launch(project, experiments, run, revision):
    outputs = {exp: destination(project, exp, run) for exp in experiments}
    for path in outputs.values():
        if path.exists():
            raise FileExistsError(f"Refusing to overwrite {path}")
    for exp, path in outputs.items():
        path.mkdir(parents=True)
        for folder in ("metadata", "logs/preflight", "raw", "summary"):
            (path / folder).mkdir(parents=True)
        meta = dict(
            version=f"paper-{exp}",
            git=revision,
            run=run,
            action=f"{exp}-only",
            batch=list(experiments),
            config=f"configs/{exp}.toml",
            defaults="configs/default.toml",
        )
        (path / "metadata/revision.json").write_text(json.dumps(meta, indent=2) + "\n")
        print(path, flush=True)
        subprocess.run(
            ["bash", "scripts/execute.sh"],
            cwd=project,
            check=True,
            env=dict(os.environ, VD_RUN=run, VD_EXPERIMENT=exp),
        )


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--config", type=Path, default=DIRECTORY / "default.toml")
    actions = cli.add_mutually_exclusive_group(required=True)
    actions.add_argument("--smoke", action="store_true",
                         help="Run isolated E1-E5 integration checks only")
    actions.add_argument(
        "--new",
        dest="experiments",
        action="store_const",
        const=BATCH,
        help="Run E5, then E1 through E4",
    )
    for exp in EXPERIMENTS:
        actions.add_argument(
            f"--{exp}-only", dest="experiments", action="store_const", const=(exp,)
        )
    args = cli.parse_args()
    if (
        args.config.resolve() != DIRECTORY / "default.toml"
        or DEFAULT["state_backend"] != "memory"
    ):
        cli.error("Only the locked default.toml memory profile is supported")
    if str(PROJECT).startswith("/mnt/") or os.name != "posix":
        cli.error("Use a native Linux filesystem")
    if args.smoke:
        subprocess.run(["bash", "scripts/smoke.sh"], cwd=PROJECT, check=True)
        return
    if subprocess.check_output(
        ["git", "status", "--porcelain", "--", "."], cwd=PROJECT
    ):
        cli.error("The source tree differs from its Git revision")
    revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=PROJECT, text=True
    ).strip()
    run = date.today().strftime("%Y%m%d") + "_" + revision[:12]
    try:
        launch(PROJECT, args.experiments, run, revision)
    except FileExistsError as exc:
        cli.error(str(exc))


if __name__ == "__main__":
    main()
