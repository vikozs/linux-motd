"""Exception types, mapped to CLI exit codes.

Exit codes (see README):
  0  all hosts succeeded
  1  at least one host failed
  2  config, inventory or template error (nothing was contacted)
  3  nothing to do
  4  aborted by the operator
  5  partial apply, rollback performed, needs a human
"""

from linux_fleet_common import ConfigError, FleetError, InventoryError

__all__ = [
    "ConfigError",
    "FleetError",
    "HostError",
    "InventoryError",
    "PartialApplyError",
    "SudoError",
    "TemplateError",
    "UserAbort",
    "VerificationError",
]


class TemplateError(FleetError):
    """Template is malformed, references an unknown field, or leaks pre-auth."""


class HostError(FleetError):
    """A single host failed. Never aborts the fleet run."""

    def __init__(self, host: str, message: str):
        self.host = host
        super().__init__(f"{host}: {message}")


class SudoError(HostError):
    """Privilege escalation failed or is not possible on this host."""


class VerificationError(HostError):
    """A write reported success but read-back did not match.

    Treated as a failure and rolled back, never reported as applied.
    """


class PartialApplyError(FleetError):
    """Apply failed partway and rollback did not fully succeed. Exit code 5."""


class UserAbort(FleetError):
    """Operator declined at an approval gate. Exit code 4."""
