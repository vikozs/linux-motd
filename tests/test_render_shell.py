"""Execute the generated POSIX renderer under a real shell.

Static review of generated shell does not count as a test. These run `sh` on the
compiled output and assert on what it actually prints.
"""

import os
import shutil
import subprocess
import textwrap

import pytest

from linux_motd.planner import load_asset
from linux_motd.template import compile_shell, parse, validate

SH = os.environ.get("LINUX_MOTD_TEST_SHELL") or shutil.which("sh") or shutil.which("dash") or shutil.which("bash")
requires_sh = pytest.mark.skipif(SH is None, reason="no POSIX shell available")

PRELUDE_STUB = textwrap.dedent(
    """
    LM_COLOR='never'
    LM_MARKERS='1'
    LM_BUDGET_MS='0'
    LM_TH_disk_pct='85'
    LM_TH_mem_pct='90'
    LM_TH_load_per_core='1.5'
    _LM_C_WARN=''
    _LM_C_CRIT=''
    _LM_C_OFF=''

    _lm_true() {
        case "${1:-}" in
            ''|0|false|False|no|No) return 1 ;;
            *) return 0 ;;
        esac
    }
    _lm_def() {
        if [ -z "${1:-}" ]; then printf '%s' "${2:-}"; else printf '%s' "$1"; fi
    }
    _lm_pad() { printf '%-*s' "${2:-0}" "${1:-}"; }
    _lm_upper() { printf '%s' "${1:-}" | tr '[:lower:]' '[:upper:]'; }
    _lm_lower() { printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]'; }
    _lm_warn() {
        _v="${1:-}"; _k="${2:-}"
        [ -z "$_v" ] || [ -z "$_k" ] && { printf '%s' "$_v"; return 0; }
        eval "_t=\\${LM_TH_${_k}:-}"
        [ -z "${_t:-}" ] && { printf '%s' "$_v"; return 0; }
        _n=$(printf '%s' "$_v" | tr -d '%')
        case "$_n" in ''|*[!0-9.]*) printf '%s' "$_v"; return 0 ;; esac
        if awk -v a="$_n" -v b="$_t" 'BEGIN{exit !(a+0 > b+0)}'; then
            if [ "$LM_MARKERS" = "1" ]; then printf '%s !!' "$_v"
            else printf '%s' "$_v"; fi
        else
            printf '%s' "$_v"
        fi
    }
    """
)


def run_template(source: str, variables: dict) -> str:
    assignments = "\n".join(
        f"{key}={_quote(value)}" for key, value in variables.items()
    )
    script = PRELUDE_STUB + "\n" + assignments + "\n" + compile_shell(parse(source))
    proc = subprocess.run(
        [SH], input=script, capture_output=True, text=True, timeout=30
    )
    assert proc.returncode == 0, f"shell failed: {proc.stderr}\n---\n{script}"
    return proc.stdout


def _quote(value: str) -> str:
    return "'" + str(value).replace("'", "'\\''") + "'"


@requires_sh
def test_literal_text():
    assert run_template("hello world\n", {}) == "hello world\n"


@requires_sh
def test_variable_substitution():
    out = run_template("host: {{ host.fqdn }}\n", {"LM_HOST_FQDN": "web01.example.com"})
    assert out == "host: web01.example.com\n"


@requires_sh
def test_percent_literal_survives_printf():
    # The classic generated-shell bug: an unescaped % eats the next argument.
    out = run_template("usage 100% done\n", {})
    assert out == "usage 100% done\n"


@requires_sh
def test_percent_next_to_a_variable():
    out = run_template("{{ disk.root_pct }}% full\n", {"LM_DISK_ROOT_PCT": "42"})
    assert out == "42% full\n"


@requires_sh
def test_line_of_dashes_is_not_an_option():
    assert run_template("------------\n", {}) == "------------\n"
    out = run_template("{{# if host.virt }}\n{{# endif }}\n--- {{ host.fqdn }}\n",
                       {"LM_HOST_FQDN": "a"})
    assert out == "--- a\n"


@requires_sh
@pytest.mark.parametrize("source, expected", [
    ("{{# if pkg.updates }}\n{{! todo }}\n{{# endif }}\nend\n", "end\n"),
    ("{{# if pkg.updates }}\n{{# else }}\nnone\n{{# endif }}\nend\n", "end\n"),
])
def test_empty_branch(source, expected):
    assert run_template(source, {"LM_PKG_UPDATES": "3"}) == expected


@requires_sh
def test_directive_after_an_expression_keeps_the_line_break():
    out = run_template("{{# if host.virt }}{{ host.virt }} {{# endif }}\nOS\n",
                       {"LM_HOST_VIRT": "kvm"})
    assert out == "kvm \nOS\n"


@requires_sh
def test_warn_on_an_ordinary_field_inside_a_loop():
    source = "{{# each disk.mounts as m }}{{ disk.root_pct | warn }}\n{{# endeach }}"
    validate(parse(source))
    out = run_template(source, {"LM_DISK_MOUNTS": "/srv|1|2|3\n", "LM_DISK_ROOT_PCT": "95"})
    assert "!!" in out


@requires_sh
def test_single_quote_in_literal():
    out = run_template("it's fine\n", {})
    assert out == "it's fine\n"


@requires_sh
def test_backslash_in_literal_is_not_expanded():
    out = run_template("path C:\\temp\n", {})
    assert out == "path C:\\temp\n"


@requires_sh
def test_value_containing_a_percent_is_not_a_format_string():
    # A hostname is attacker-influenced on a compromised host. It must be data.
    out = run_template("{{ host.fqdn }}\n", {"LM_HOST_FQDN": "%s%s%n"})
    assert out == "%s%s%n\n"


@requires_sh
def test_default_filter_when_empty():
    out = run_template('{{ meta.owner_team | default:"unassigned" }}\n',
                       {"LM_META_OWNER_TEAM": ""})
    assert out == "unassigned\n"


@requires_sh
def test_default_filter_when_set():
    out = run_template('{{ meta.owner_team | default:"unassigned" }}\n',
                       {"LM_META_OWNER_TEAM": "Platform"})
    assert out == "Platform\n"


@requires_sh
def test_pad_filter():
    out = run_template("[{{ host.short | pad:6 }}]\n", {"LM_HOST_SHORT": "db"})
    assert out == "[db    ]\n"


@requires_sh
def test_upper_filter():
    out = run_template("{{ meta.environment | upper }}\n", {"LM_META_ENVIRONMENT": "prod"})
    assert out == "PROD\n"


@requires_sh
def test_conditional_true():
    out = run_template("{{# if pkg.updates }}updates: {{ pkg.updates }}\n{{# endif }}",
                       {"LM_PKG_UPDATES": "7"})
    assert out == "updates: 7\n"


@requires_sh
def test_conditional_false_when_zero():
    out = run_template("{{# if pkg.updates }}updates\n{{# endif }}",
                       {"LM_PKG_UPDATES": "0"})
    assert out == ""


@requires_sh
def test_conditional_false_when_empty():
    out = run_template("{{# if pkg.updates }}updates\n{{# endif }}",
                       {"LM_PKG_UPDATES": ""})
    assert out == ""


@requires_sh
def test_negated_conditional():
    out = run_template("{{# if not pkg.updates }}up to date\n{{# endif }}",
                       {"LM_PKG_UPDATES": "0"})
    assert out == "up to date\n"


@requires_sh
def test_else_branch():
    out = run_template(
        "{{# if pkg.updates }}some\n{{# else }}none\n{{# endif }}",
        {"LM_PKG_UPDATES": ""},
    )
    assert out == "none\n"


@requires_sh
def test_loop_over_mounts():
    mounts = "/var|1G|10G|10\n/srv|9G|10G|90\n"
    out = run_template(
        "{{# each disk.mounts as m }}{{ m.path }} {{ m.pct }}\n{{# endeach }}",
        {"LM_DISK_MOUNTS": mounts},
    )
    assert out == "/var 10\n/srv 90\n"


@requires_sh
def test_loop_over_empty_list_prints_nothing():
    out = run_template(
        "{{# each disk.mounts as m }}{{ m.path }}\n{{# endeach }}",
        {"LM_DISK_MOUNTS": ""},
    )
    assert out == ""


@requires_sh
def test_warn_below_threshold_is_plain():
    out = run_template("{{ disk.root_pct | warn }}\n", {"LM_DISK_ROOT_PCT": "50"})
    assert out == "50\n"


@requires_sh
def test_warn_above_threshold_gets_a_marker():
    # The marker matters: the pam hook cannot carry colour, so colour alone
    # would make breaches invisible in the mode that reaches every login.
    out = run_template("{{ disk.root_pct | warn }}\n", {"LM_DISK_ROOT_PCT": "91"})
    assert "91" in out
    assert "!!" in out


@requires_sh
def test_warn_on_a_non_numeric_value_does_not_crash():
    out = run_template("{{ disk.root_pct | warn }}\n", {"LM_DISK_ROOT_PCT": "n/a"})
    assert out == "n/a\n"


@requires_sh
def test_warn_in_a_loop_uses_the_member_threshold():
    out = run_template(
        "{{# each disk.mounts as m }}{{ m.pct | warn }}\n{{# endeach }}",
        {"LM_DISK_MOUNTS": "/srv|9G|10G|95\n"},
    )
    assert "95" in out and "!!" in out


@requires_sh
def test_unset_variable_renders_empty_not_an_error():
    # set -u is on in the real prelude; every expansion must be defaulted.
    out = run_template("[{{ host.serial }}]\n", {})
    assert out == "[]\n"


# ---------------------------------------------------------------------------
# The profile.d guard, which is the highest-blast-radius code in the project
# ---------------------------------------------------------------------------


@requires_sh
def test_profile_hook_is_silent_in_a_non_interactive_shell():
    """A profile.d script that writes unconditionally corrupts scp and rsync."""
    hook = load_asset("profile_hook.sh").replace("@RENDER_PATH@", "/bin/echo")
    hook = hook.replace("@VERSION@", "test").replace("@BUILD_STAMP@", "test")
    script = f"{hook}\n"
    proc = subprocess.run(
        [SH, "-c", ". /dev/stdin"], input=script, capture_output=True, text=True
    )
    assert proc.stdout == "", (
        "profile.d hook produced output in a non-interactive shell; "
        "this corrupts scp, sftp and rsync fleet-wide"
    )


@requires_sh
def test_profile_hook_is_silent_when_stdout_is_a_pipe():
    hook = load_asset("profile_hook.sh").replace("@RENDER_PATH@", "/bin/echo")
    hook = hook.replace("@VERSION@", "test").replace("@BUILD_STAMP@", "test")
    proc = subprocess.run(
        [SH, "-c", "set -i; . /dev/stdin | cat"],
        input=hook,
        capture_output=True,
        text=True,
    )
    assert proc.stdout == ""


@requires_sh
def test_profile_hook_respects_quiet_env():
    hook = load_asset("profile_hook.sh").replace("@RENDER_PATH@", "/bin/echo")
    hook = hook.replace("@VERSION@", "test").replace("@BUILD_STAMP@", "test")
    env = dict(os.environ, LINUX_MOTD_QUIET="1")
    proc = subprocess.run(
        [SH, "-c", ". /dev/stdin"], input=hook, capture_output=True, text=True, env=env
    )
    assert proc.stdout == ""


@requires_sh
def test_renderer_exits_silently_without_a_tty():
    """The renderer itself guards too, in case it is invoked directly."""
    prelude = load_asset("render_prelude.sh")
    for placeholder in (
        "VERSION", "BUILD_STAMP", "TEMPLATE_ORIGIN", "CACHE_DIR", "CACHE_VERSION",
        "STALE_AFTER", "COLOR", "MARKERS", "EXTRA_MOUNTS",
        "MAX_RENDER_MS", "THRESHOLDS", "META",
    ):
        prelude = prelude.replace(f"@{placeholder}@", "")
    script = prelude + "\nprintf 'BANNER\\n'\n"
    proc = subprocess.run([SH], input=script, capture_output=True, text=True, timeout=30)
    assert "BANNER" not in proc.stdout, (
        "renderer produced output with no tty; it must exit silently"
    )
