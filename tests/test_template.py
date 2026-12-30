"""Template parsing, validation and compilation."""

import pytest

from linux_motd.errors import TemplateError
from linux_motd.template import compile_shell, parse, render_python, validate


def compile_source(source: str) -> str:
    return compile_shell(parse(source))


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def test_plain_text_round_trips():
    assert render_python(parse("hello\n"), {}) == "hello\n"


def test_expression_substitution():
    result = render_python(parse("host is {{ host.fqdn }}"), {"host.fqdn": "web01"})
    assert result == "host is web01"


def test_comment_is_stripped():
    assert render_python(parse("{{! nothing }}text"), {}) == "text"


def test_comment_on_its_own_line_leaves_no_blank_line():
    assert render_python(parse("{{! note }}\nreal\n"), {}) == "real\n"


def test_default_filter():
    node = parse('{{ meta.owner_team | default:"unassigned" }}')
    assert render_python(node, {"meta.owner_team": ""}) == "unassigned"
    assert render_python(node, {"meta.owner_team": "Platform"}) == "Platform"


def test_pad_filter():
    assert render_python(parse("[{{ host.short | pad:6 }}]"), {"host.short": "db"}) == "[db    ]"


def test_upper_filter():
    assert render_python(parse("{{ meta.environment | upper }}"),
                         {"meta.environment": "prod"}) == "PROD"


def test_chained_filters():
    node = parse('{{ meta.environment | default:"dev" | upper }}')
    assert render_python(node, {"meta.environment": ""}) == "DEV"


def test_pipe_inside_quoted_default_is_not_a_separator():
    node = parse('{{ meta.owner_team | default:"a|b" }}')
    assert render_python(node, {"meta.owner_team": ""}) == "a|b"


def test_conditional_true_and_false():
    node = parse("{{# if pkg.updates }}yes{{# endif }}")
    assert render_python(node, {"pkg.updates": "3"}) == "yes"
    assert render_python(node, {"pkg.updates": ""}) == ""
    assert render_python(node, {"pkg.updates": "0"}) == ""


def test_conditional_else():
    node = parse("{{# if pkg.updates }}some{{# else }}none{{# endif }}")
    assert render_python(node, {"pkg.updates": "0"}) == "none"


def test_negated_conditional():
    node = parse("{{# if not pkg.updates }}clean{{# endif }}")
    assert render_python(node, {"pkg.updates": "0"}) == "clean"


def test_loop():
    node = parse("{{# each disk.mounts as m }}{{ m.path }}:{{ m.pct }} {{# endeach }}")
    context = {
        "disk.mounts": [
            {"path": "/var", "pct": "70"},
            {"path": "/srv", "pct": "12"},
        ]
    }
    assert render_python(node, context) == "/var:70 /srv:12 "


def test_unknown_filter_rejected():
    with pytest.raises(TemplateError, match="unknown filter"):
        parse("{{ host.fqdn | sparkle }}")


def test_pad_without_width_rejected():
    with pytest.raises(TemplateError, match="pad requires a width"):
        parse("{{ host.fqdn | pad }}")


def test_default_without_value_rejected():
    with pytest.raises(TemplateError, match="default requires a value"):
        parse("{{ host.fqdn | default }}")


def test_unclosed_if_rejected():
    with pytest.raises(TemplateError):
        parse("{{# if pkg.updates }}stuck")


def test_endif_without_if_rejected():
    with pytest.raises(TemplateError, match="endif without if"):
        parse("{{# endif }}")


def test_unrecognised_directive_rejected():
    with pytest.raises(TemplateError, match="unrecognised directive"):
        parse("{{# unless x }}{{# endif }}")


def test_error_reports_a_line_number():
    with pytest.raises(TemplateError, match=r":3:"):
        parse("line one\nline two\n{{ host.fqdn | nope }}\n")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_unknown_field_is_a_load_error_not_a_blank():
    # A silently empty banner field is the kind of defect nobody notices.
    with pytest.raises(TemplateError, match="unknown field 'host.nonsense'"):
        validate(parse("{{ host.nonsense }}"))


def test_known_field_passes():
    validate(parse("{{ host.fqdn }} {{ sys.uptime }}"))


def test_meta_var_from_inventory_is_accepted():
    validate(parse("{{ meta.owner_team }}"), meta_ok=["owner_team"])


def test_undeclared_meta_var_is_rejected():
    with pytest.raises(TemplateError, match="unknown field 'meta.nope'"):
        validate(parse("{{ meta.nope }}"), meta_ok=["owner_team"])


def test_warn_without_threshold_is_rejected():
    # A filter that can never fire is a bug, not a harmless no-op.
    with pytest.raises(TemplateError, match="no configured threshold"):
        validate(parse("{{ sys.uptime | warn }}"))


def test_warn_with_threshold_passes():
    validate(parse("{{ disk.root_pct | warn }}"))


def test_iterating_a_non_list_is_rejected():
    with pytest.raises(TemplateError, match="is not a list"):
        validate(parse("{{# each host.fqdn as h }}x{{# endeach }}"))


def test_unknown_loop_member_is_rejected():
    with pytest.raises(TemplateError, match="not a member of disk.mounts"):
        validate(parse("{{# each disk.mounts as m }}{{ m.colour }}{{# endeach }}"))


def test_loop_members_pass():
    validate(parse("{{# each disk.mounts as m }}{{ m.path }}{{ m.pct | warn }}{{# endeach }}"))


# ---------------------------------------------------------------------------
# Issue mode: the pre-auth restriction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field",
    [
        "host.fqdn",
        "host.ip4",
        "os.kernel",
        "sys.uptime",
        "disk.root_pct",
        "pkg.updates",
        "svc.failed_list",
        "audit.fail",
        "harden.profile",
    ],
)
def test_issue_mode_rejects_reconnaissance_fields(field):
    with pytest.raises(TemplateError, match="not permitted in a pre-auth banner"):
        validate(parse("{{ " + field + " }}"), issue_mode=True)


def test_issue_mode_allows_policy_meta():
    validate(parse("{{ meta.classification }} {{ meta.ticket_url }}"), issue_mode=True)


def test_issue_mode_rejects_build_stamp():
    # Identifies tooling to an unauthenticated viewer.
    with pytest.raises(TemplateError, match="not permitted in a pre-auth banner"):
        validate(parse("{{ meta.build_stamp }}"), issue_mode=True)


def test_issue_mode_rejects_loops():
    with pytest.raises(TemplateError, match="loops are not permitted"):
        validate(
            parse("{{# each disk.mounts as m }}{{ m.path }}{{# endeach }}"),
            issue_mode=True,
        )


def test_issue_mode_rejects_field_inside_a_conditional():
    with pytest.raises(TemplateError, match="not permitted in a pre-auth banner"):
        validate(parse("{{# if host.fqdn }}x{{# endif }}"), issue_mode=True)


def test_validation_reports_every_problem_at_once():
    with pytest.raises(TemplateError) as exc:
        validate(parse("{{ host.fqdn }} {{ sys.uptime }}"), issue_mode=True)
    assert str(exc.value).count("not permitted") == 2


# ---------------------------------------------------------------------------
# Shell compilation
# ---------------------------------------------------------------------------


def test_compiles_to_printf():
    out = compile_source("hello\n")
    assert "printf 'hello\\n'" in out


def test_expression_becomes_a_shell_variable():
    out = compile_source("{{ host.fqdn }}")
    assert "$LM_HOST_FQDN" in out or "${LM_HOST_FQDN:-}" in out


def test_percent_in_literal_is_escaped():
    # An unescaped % would be read by printf as a format specifier.
    out = compile_source("100% full\n")
    assert "100%% full" in out


def test_single_quote_in_literal_is_escaped():
    out = compile_source("it's here\n")
    assert "'\\''" in out


def test_backslash_in_literal_is_escaped():
    out = compile_source("back\\slash\n")
    assert "back\\\\slash" in out


def test_conditional_compiles_to_if():
    out = compile_source("{{# if pkg.updates }}x{{# endif }}")
    assert "_lm_true" in out
    assert out.strip().endswith("fi")


def test_negated_conditional_compiles_to_negated_test():
    out = compile_source("{{# if not pkg.updates }}x{{# endif }}")
    assert "! _lm_true" in out


def test_loop_compiles_to_while_read():
    out = compile_source("{{# each disk.mounts as m }}{{ m.path }}{{# endeach }}")
    assert "while IFS='|'" in out
    assert "lm_m_path" in out
    assert "done" in out


def test_warn_passes_its_threshold_key():
    out = compile_source("{{ disk.root_pct | warn }}")
    assert "_lm_warn" in out
    assert "disk_pct" in out


def test_default_filter_compiles_to_helper():
    out = compile_source('{{ meta.owner_team | default:"none" }}')
    assert "_lm_def" in out


def test_compiled_output_has_no_unresolved_placeholders():
    out = compile_source("{{ host.fqdn }}\n{{# if pkg.updates }}x{{# endif }}\n")
    assert "{{" not in out and "}}" not in out
