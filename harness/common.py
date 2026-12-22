import json, hashlib
from datetime import date, datetime
from enum import Enum
from pydantic import BaseModel

from harness.paths import PROJECT as ROOT


def native(x):
    if isinstance(x, BaseModel):
        return native(x.model_dump(mode="json"))
    if isinstance(x, dict):
        return {str(k): native(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [native(v) for v in x]
    if isinstance(x, Enum):
        return native(x.value)
    if isinstance(x, (datetime, date)):
        return x.isoformat()
    return x


def encode(x):
    return json.dumps(
        native(x),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def digest(x):
    return hashlib.sha256(encode(x)).hexdigest()
