"""linux-motd: Linux Fleet MOTD Editor.

Push a consistent, informative login banner to every host in a fleet over SSH.
Backs up what is there, installs a renderer that keeps the banner current, and
can put every host back exactly as it was.
"""

from .config import Config, load_config
from .errors import (
    ConfigError,
    FleetError,
    HostError,
    InventoryError,
    PartialApplyError,
    TemplateError,
    UserAbort,
    VerificationError,
)
from .template import Template, compile_shell, parse, render_python, validate
from .version import __version__, build_stamp, version_string

__all__ = [
    "Config",
    "ConfigError",
    "FleetError",
    "HostError",
    "InventoryError",
    "PartialApplyError",
    "Template",
    "TemplateError",
    "UserAbort",
    "VerificationError",
    "__version__",
    "build_stamp",
    "compile_shell",
    "load_config",
    "parse",
    "render_python",
    "validate",
    "version_string",
]
