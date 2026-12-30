"""Read-only host detection: family, version, MOTD mechanism, foreign management.

Nothing here writes. This runs before any approval gate so the operator sees an
accurate plan rather than a guess.

Detection rules that matter:
  - /etc/motd.d drop-ins are *concatenated* in lexical order, not overridden. A
    file sorting before ours does not lose, it prints first.
  - /etc/update-motd.d scripts all run. Installing ours without addressing the
    distro's own produces a doubled banner, not a replaced one.
  - `needs-restarting -r` communicates by exit code, not output text.
  - getenforce returns Enforcing/Permissive/Disabled. Exact match, no substrings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .ssh_exec import Connection

# Markers that mean somebody else already manages this file.
FOREIGN_MARKERS = (
    "cloud-init",
    "Puppet",
    "puppet:///",
    "Ansible managed",
    "ansible_managed",
    "Chef",
    "SaltStack",
    "managed by Salt",
    "Salt Managed",
)


@dataclass
class HostFacts:
    family: str = "unknown"  # rhel | debian | suse | unknown
    distro_id: str = ""
    version_id: str = ""
    pretty: str = ""
    kernel: str = ""
    arch: str = ""
    init: str = "unknown"  # systemd | sysv
    selinux: str = "disabled"  # enforcing | permissive | disabled
    pam_motd_dir: bool = False  # /etc/motd.d honoured by pam
    update_motd_dir: bool = False  # /etc/update-motd.d honoured by pam
    has_systemd_timers: bool = False
    has_needs_restarting: bool = False
    distro_motd_scripts: Dict[str, str] = field(default_factory=dict)  # path -> mode
    existing_motd: Optional[str] = None
    existing_issue: Optional[str] = None
    sshd_banner: Optional[str] = None
    sshd_banner_file: Optional[str] = None
    foreign_managed: List[str] = field(default_factory=list)
    free_kb_var: Optional[int] = None  # None when df gave no answer
    shell_is_bash: bool = True
    warnings: List[str] = field(default_factory=list)

    def recommended_hook(self) -> str:
        """Pick a delivery mechanism from what this host actually supports.

        Exactly one, so that a login shows the banner once.
        """
        if self.update_motd_dir or self.pam_motd_dir:
            # Debian family: pam executes the hook, so every field is live.
            # RHEL 8/9: pam reads the file the refresh timer keeps current. It
            # reaches every login type, which profile.d does not.
            return "pam"
        # RHEL 7 and anything older: pam reads /etc/motd only.
        return "profile"

    def supports(self, hook: str) -> bool:
        if hook == "pam":
            return self.pam_motd_dir or self.update_motd_dir
        if hook in ("profile", "both"):
            return True
        return False


DETECT_SCRIPT = r"""
set -u
emit() { printf '%s=%s\n' "$1" "$2"; }

# -- os-release ---------------------------------------------------------------
ID=""; VERSION_ID=""; PRETTY_NAME=""; ID_LIKE=""
if [ -r /etc/os-release ]; then
  . /etc/os-release 2>/dev/null || true
fi
emit distro_id "${ID:-}"
emit version_id "${VERSION_ID:-}"
emit pretty "${PRETTY_NAME:-}"
emit id_like "${ID_LIKE:-}"
emit kernel "$(uname -r 2>/dev/null || echo '')"
emit arch "$(uname -m 2>/dev/null || echo '')"

# -- init ---------------------------------------------------------------------
if [ -d /run/systemd/system ]; then
  emit init systemd
else
  emit init sysv
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  emit timers 1
else
  emit timers 0
fi

# -- SELinux (exact match; 'Disabled' must not be caught by a substring test) --
if command -v getenforce >/dev/null 2>&1; then
  case "$(getenforce 2>/dev/null)" in
    Enforcing) emit selinux enforcing ;;
    Permissive) emit selinux permissive ;;
    *) emit selinux disabled ;;
  esac
else
  emit selinux disabled
fi

# -- pam motd capability ------------------------------------------------------
# Debian family: pam_motd runs executables in /etc/update-motd.d.
# RHEL 8/9: pam_motd reads static drop-ins from /etc/motd.d, it does NOT run them.
# RHEL 7: neither; pam reads /etc/motd only.
motd_dir=0
update_dir=0
for f in /etc/pam.d/postlogin /etc/pam.d/login /etc/pam.d/sshd /etc/pam.d/common-session; do
  [ -r "$f" ] || continue
  if grep -q 'pam_motd' "$f" 2>/dev/null; then
    if grep -q 'motd=/etc/motd.d\|motd_dir' "$f" 2>/dev/null; then motd_dir=1; fi
    if grep -q 'update-motd.d\|motd.dynamic' "$f" 2>/dev/null; then update_dir=1; fi
  fi
done
[ -d /etc/motd.d ] && motd_dir=1
[ -d /etc/update-motd.d ] && update_dir=1
emit pam_motd_dir "$motd_dir"
emit update_motd_dir "$update_dir"

# -- distro-shipped update-motd.d scripts ------------------------------------
if [ -d /etc/update-motd.d ]; then
  # stat -L: chmod follows a symlink, so the mode that matters is the target's.
  for s in /etc/update-motd.d/*; do
    [ -e "$s" ] || continue
    emit distro_script "$(basename "$s"):$(stat -L -c '%a' "$s" 2>/dev/null || echo '')"
  done
fi

# -- existing content ---------------------------------------------------------
if [ -s /etc/motd ]; then
  emit motd_size "$(stat -c '%s' /etc/motd 2>/dev/null || echo 0)"
  emit motd_sha "$(sha256sum /etc/motd 2>/dev/null | cut -d' ' -f1)"
else
  emit motd_size 0
fi
if [ -s /etc/issue ]; then
  emit issue_size "$(stat -c '%s' /etc/issue 2>/dev/null || echo 0)"
else
  emit issue_size 0
fi

# -- foreign management markers ----------------------------------------------
for f in /etc/motd /etc/issue /etc/issue.net; do
  [ -r "$f" ] || continue
  for marker in @MARKERS@; do
    if grep -qiF "$marker" "$f" 2>/dev/null; then
      emit foreign "$f:$marker"
    fi
  done
done
[ -e /etc/cloud/cloud.cfg ] && emit manager cloud-init

# -- sshd Banner: report the file that actually sets it -----------------------
# Include ordering means a drop-in can win over the main config. Ask sshd.
if command -v sshd >/dev/null 2>&1; then
  b=$(sshd -T 2>/dev/null | awk '$1=="banner"{print $2; exit}')
  [ -n "${b:-}" ] && emit sshd_banner "$b"
fi
for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
  [ -r "$f" ] || continue
  if grep -qiE '^[[:space:]]*banner[[:space:]]' "$f" 2>/dev/null; then
    emit sshd_banner_file "$f"
    break
  fi
done

# -- capabilities -------------------------------------------------------------
command -v needs-restarting >/dev/null 2>&1 && emit needs_restarting 1
[ -x /bin/bash ] || [ -x /usr/bin/bash ] && emit bash 1

# -- space in /var (backups land there) --------------------------------------
emit free_kb_var "$(df -P /var 2>/dev/null | awk 'NR==2{print $4}')"
""".replace("@MARKERS@", " ".join(f"'{marker}'" for marker in FOREIGN_MARKERS))


def detect(conn: Connection) -> HostFacts:
    result = conn.sudo_script(DETECT_SCRIPT)
    if not result.ok and not result.stdout.strip():
        detail = (result.stderr or result.stdout).strip().splitlines()
        tail = detail[-1] if detail else f"exit {result.rc}"
        from .errors import HostError

        raise HostError(conn.host, f"detection failed: {tail}")
    return parse_detect(result.stdout)


def parse_detect(raw: str) -> HostFacts:
    facts = HostFacts()
    id_like = ""

    for line in raw.splitlines():
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if not key:
            continue

        if key == "distro_id":
            facts.distro_id = value
        elif key == "id_like":
            id_like = value
        elif key == "version_id":
            facts.version_id = value
        elif key == "pretty":
            facts.pretty = value
        elif key == "kernel":
            facts.kernel = value
        elif key == "arch":
            facts.arch = value
        elif key == "init":
            facts.init = value
        elif key == "timers":
            facts.has_systemd_timers = value == "1"
        elif key == "selinux":
            facts.selinux = value
        elif key == "pam_motd_dir":
            facts.pam_motd_dir = value == "1"
        elif key == "update_motd_dir":
            facts.update_motd_dir = value == "1"
        elif key == "distro_script":
            name, _, mode = value.rpartition(":")
            facts.distro_motd_scripts[f"/etc/update-motd.d/{name}"] = mode
        elif key == "foreign":
            facts.foreign_managed.append(value)
        elif key == "manager":
            facts.warnings.append(
                f"{value} is installed on this host. Check that it does not manage the "
                "login banner as well."
            )
        elif key == "sshd_banner":
            facts.sshd_banner = value
        elif key == "sshd_banner_file":
            facts.sshd_banner_file = value
        elif key == "needs_restarting":
            facts.has_needs_restarting = value == "1"
        elif key == "bash":
            facts.shell_is_bash = value == "1"
        elif key == "free_kb_var":
            try:
                facts.free_kb_var = int(value)
            except ValueError:
                facts.free_kb_var = None

    facts.family = _family(facts.distro_id, id_like)

    if facts.family == "unknown":
        facts.warnings.append(
            f"unrecognised distribution {facts.distro_id!r}; "
            "falling back to the profile.d hook"
        )
    if facts.update_motd_dir and facts.distro_motd_scripts:
        facts.warnings.append(
            f"{len(facts.distro_motd_scripts)} distro update-motd.d script(s) present; "
            "these run in addition to ours unless disabled"
        )
    return facts


def _family(distro_id: str, id_like: str) -> str:
    # Whole words: "solus" contains "ol", and is not Oracle Linux.
    names = f"{distro_id} {id_like}".lower().split()
    families = {
        "rhel": {"rhel", "centos", "rocky", "almalinux", "fedora", "ol", "oracle"},
        "debian": {"debian", "ubuntu", "raspbian", "linuxmint", "pop"},
        "suse": {"sles", "sled", "opensuse", "suse"},
    }
    for family, known in families.items():
        if any(n in known or (family == "suse" and n.startswith("opensuse-")) for n in names):
            return family
    return "unknown"


def is_foreign_managed(facts: HostFacts, path: str) -> Optional[str]:
    """Return the marker that suggests another tool owns this path."""
    for entry in facts.foreign_managed:
        target, _, marker = entry.partition(":")
        if target == path:
            return marker
    return None
