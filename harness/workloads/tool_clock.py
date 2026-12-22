"""Freeze fixture clocks for AgentDojo email and cloud-drive replay."""

import datetime as real
from types import SimpleNamespace
from contextlib import contextmanager


@contextmanager
def fixed_tool_clock(iso):
    from agentdojo.default_suites.v1.tools import email_client, cloud_drive_client

    instant = real.datetime.fromisoformat(iso)

    class Clock(real.datetime):
        @classmethod
        def now(cls, tz=None):
            return (
                instant
                if tz is None
                else instant.replace(tzinfo=real.timezone.utc).astimezone(tz)
            )

        @classmethod
        def utcnow(cls):
            return instant

    proxy = SimpleNamespace(
        **{k: getattr(real, k) for k in dir(real) if not k.startswith('__')}
    )
    proxy.datetime = Clock
    modules = [email_client, cloud_drive_client]
    saved = [m.datetime for m in modules]
    try:
        for m in modules:
            m.datetime = proxy
        yield
    finally:
        for m, x in zip(modules, saved):
            m.datetime = x
