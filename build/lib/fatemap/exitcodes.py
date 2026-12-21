"""The one place exit codes are defined. CI pipelines depend on these values."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    CLEAN = 0      # no shared fate above policy.fail_on (diff/watch: no drift)
    SHARED = 1     # shared fate found (diff/watch: drift found)
    FAILED = 2     # could not complete: config error, bad snapshot, every endpoint failed, refused output
    PARTIAL = 3    # some endpoints UNKNOWN, OPAQUE or PARTIAL, and nothing shared among the rest
