"""Pre-auth banner: sentinel handling, adoption, backslash escaping."""

import pytest

from linux_motd.errors import TemplateError
from linux_motd.issue import (
    banner_effective,
    compose,
    escape_backslashes,
    is_default_issue,
    missing_phrases,
    split_managed,
)

BEGIN = "# BEGIN linux-motd managed block"
END = "# END linux-motd managed block"


def test_split_no_sentinels():
    block = split_managed("hand written\n", BEGIN, END)
    assert not block.is_managed
    assert block.before == "hand written\n"


def test_split_finds_managed_block():
    content = f"top\n{BEGIN}\nbody\n{END}\nbottom\n"
    block = split_managed(content, BEGIN, END)
    assert block.is_managed
    assert block.before == "top\n"
    assert "body" in block.managed
    assert block.after == "bottom\n"


def test_opening_sentinel_without_closing_is_an_error():
    # Guessing where the block ends could eat somebody else's content.
    with pytest.raises(TemplateError, match="no matching"):
        split_managed(f"{BEGIN}\nbody\n", BEGIN, END)


def test_compose_creates_block_when_file_absent():
    content, adopt = compose(None, "banner\n", begin=BEGIN, end=END)
    assert content == f"{BEGIN}\nbanner\n{END}\n"
    assert adopt is False


def test_compose_replaces_only_the_managed_block():
    existing = f"keep above\n{BEGIN}\nold\n{END}\nkeep below\n"
    content, _ = compose(existing, "new\n", begin=BEGIN, end=END)
    assert content.startswith("keep above\n")
    assert content.endswith("keep below\n")
    assert "old" not in content
    assert "new" in content


def test_content_outside_sentinels_survives_byte_for_byte():
    # This is what makes co-tenancy with linux-harden safe.
    existing = f"  odd   spacing\t\n{BEGIN}\nold\n{END}\ntrailing   \n"
    content, _ = compose(existing, "new\n", begin=BEGIN, end=END)
    assert content.startswith("  odd   spacing\t\n")
    assert content.endswith("trailing   \n")


@pytest.mark.parametrize(
    "default",
    ["", "\n", "\\S\n", "Kernel \\r on an \\m\n", "Ubuntu 22.04.3 LTS \\n \\l\n",
     "Ubuntu 22.04.3 LTS\n", "Debian GNU/Linux 12\n", "Debian GNU/Linux trixie/sid\n"],
)
def test_distro_defaults_are_replaced_without_adoption(default):
    content, adopt = compose(default, "banner\n", begin=BEGIN, end=END)
    assert adopt is False
    assert "banner" in content


def test_hand_written_content_requires_adoption():
    existing = "Property of Example Corp. Call 555-0100 if lost.\n"
    content, adopt = compose(existing, "banner\n", begin=BEGIN, end=END)
    assert adopt is True
    assert content == existing  # untouched until adoption is approved


def test_a_text_that_starts_like_a_default_is_hand_written():
    assert not is_default_issue("Ubuntu servers of the finance team\n")


def test_blocks_of_older_versions_are_recognised():
    old = "top\n# BEGIN linux-motd managed block\nold\n# END linux-motd managed block\nend\n"
    content, adopt = compose(old, "new\n", begin="# BEGIN x", end="# END x")
    assert (content, adopt) == ("top\n# BEGIN x\nnew\n# END x\nend\n", False)


def test_template_may_not_contain_a_sentinel():
    with pytest.raises(TemplateError):
        compose(None, f"a\n{END}\nb\n", begin=BEGIN, end=END)


def test_adoption_preserves_the_original_below_the_block():
    existing = "Property of Example Corp.\n"
    content, adopt = compose(existing, "banner\n", begin=BEGIN, end=END, adopt=True)
    assert adopt is False
    assert "banner" in content
    assert existing in content


def test_second_run_is_idempotent():
    first, _ = compose(None, "banner\n", begin=BEGIN, end=END)
    second, _ = compose(first, "banner\n", begin=BEGIN, end=END)
    assert first == second


def test_is_default_issue():
    assert is_default_issue(None)
    assert is_default_issue("")
    assert is_default_issue("\\S\n")
    assert not is_default_issue("Property of Example Corp.\nDo not enter.\nSeriously.\nNo.\n")


# ---------------------------------------------------------------------------
# Backslash escaping
# ---------------------------------------------------------------------------


def test_backslashes_are_escaped():
    # getty expands \m and \r in /etc/issue, leaking kernel and hostname
    # pre-auth. sshd does not expand them in /etc/issue.net. Escape by default.
    assert escape_backslashes("Kernel \\r on \\m") == "Kernel \\\\r on \\\\m"


def test_escaping_is_idempotent_in_effect():
    once = escape_backslashes("\\m")
    assert "\\\\m" == once


# ---------------------------------------------------------------------------
# Required phrases
# ---------------------------------------------------------------------------


def test_missing_phrases_detected():
    rendered = "Authorised use only.\n"
    assert missing_phrases(rendered, ["Authorised use only."]) == []
    assert missing_phrases(rendered, ["monitored"]) == ["monitored"]


def test_no_required_phrases_configured_means_nothing_missing():
    assert missing_phrases("anything", []) == []


# ---------------------------------------------------------------------------
# sshd Banner reporting
# ---------------------------------------------------------------------------


def test_banner_not_effective_when_unset():
    # Writing the file with no Banner directive means it is never displayed.
    assert banner_effective(None, "/etc/issue.net") is False
    assert banner_effective("none", "/etc/issue.net") is False


def test_banner_effective_when_pointed_at_our_file():
    assert banner_effective("/etc/issue.net", "/etc/issue.net") is True


def test_banner_pointing_elsewhere_is_not_effective():
    assert banner_effective("/etc/ssh/banner.txt", "/etc/issue.net") is False
