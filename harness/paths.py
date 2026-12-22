"""Batch locations shared by the launcher, workers and analyzers."""

import os
from pathlib import Path
import re

PROJECT = Path(__file__).resolve().parents[1]
EXPERIMENTS = ("e1", "e2", "e3", "e4", "e5")


def destination(project, experiment, run):
    if experiment not in EXPERIMENTS or not re.fullmatch(r"[0-9]{8}_[0-9a-f]{12}", run):
        raise ValueError("Invalid experiment or batch identifier")
    path = project / "results" / f"paper-{experiment}" / run
    if path.resolve() != path or path.is_symlink():
        raise ValueError("Invalid run path")
    return path


RUN_ID = os.environ.get("VD_RUN", "")
OUTPUT = (
    destination(PROJECT, os.environ["VD_EXPERIMENT"], RUN_ID)
    if RUN_ID
    else PROJECT / "results" / "unselected"
)
