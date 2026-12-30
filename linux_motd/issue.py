"""Pre-auth banner: /etc/issue and /etc/issue.net.

Different audience, different rules. This file is displayed BEFORE authentication,
so everything in it is visible to an unauthenticated viewer. Field restriction is
enforced in template.validate(issue_mode=True), at load time.

Ownership is split with linux-harden and the split is deliberate:

  linux-motd   content, inside sentinel markers
  linux-harden file mode and ownership (CIS 1.7.4-1.7.6), and the sshd Banner
               directive, including working out which sshd_config file is
               actually effective

Only text between the sentinels is ever replaced. Everything outside is preserved
byte for byte, which is what makes co-tenancy safe. Two tools writing the same
file with no agreed boundary is the sshd drop-in precedence bug wearing a hat.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .errors import TemplateError

# Distro-default issue contents. Replacing one of these is not "adopting" anything.
DEFAULT_ISSUE_PATTERNS = (
    re.compile(r"^\s*$"),
    re.compile(r"^\s*\\S\s*$"),
    re.compile(r"^\s*Kernel \\r on an \\m\s*$"),
    re.compile(r"^\s*Debian GNU/Linux .* \\n \\l\s*$"),
    re.compile(r"^\s*Ubuntu .* \\n \\l\s*$"),
    # issue.net has no \n \l. The rest is matched closely: "Ubuntu servers of the
    # finance team" is something a person wrote.
    re.compile(r"^\s*Debian GNU/Linux [a-z0-9./]+\s*$"),
    re.compile(r"^\s*Ubuntu \d+\.\d+(\.\d+)?( LTS)?\s*$"),
    re.compile(r"^\s*\\S\s*Kernel \\r on an \\m\s*$"),
)


# The markers of 1.0 and 1.1. A file that still has them is ours, and a push
# replaces them with the configured ones.
OLD_SENTINELS = ("# BEGIN linux-motd managed block", "# END linux-motd managed block")


@dataclass
class IssueBlock:
    before: str
    managed: Optional[str]
    after: str

    @property
    def is_managed(self) -> bool:
        return self.managed is not None


def split_managed(content: str, begin: str, end: str) -> IssueBlock:
    """Split existing content into before / managed / after."""
    if not content:
        return IssueBlock(before="", managed=None, after="")

    start = content.find(begin)
    if start == -1:
        return IssueBlock(before=content, managed=None, after="")

    stop = content.find(end, start)
    if stop == -1:
        # Opening sentinel with no closing one. Refuse to guess where it ends.
        raise TemplateError(
            f"found {begin!r} with no matching {end!r}. "
            "Refusing to guess where the managed block ends; fix the file by hand."
        )

    stop_end = stop + len(end)
    if stop_end < len(content) and content[stop_end] == "\n":
        stop_end += 1

    return IssueBlock(
        before=content[:start],
        managed=content[start:stop_end],
        after=content[stop_end:],
    )


def is_default_issue(content: Optional[str]) -> bool:
    """True when the file looks like an untouched distro default."""
    if content is None:
        return True
    stripped = content.strip()
    if not stripped:
        return True
    lines = [ln for ln in stripped.splitlines() if ln.strip()]
    if len(lines) > 3:
        return False
    return all(
        any(pattern.match(line) for pattern in DEFAULT_ISSUE_PATTERNS) for line in lines
    )


def compose(
    existing: Optional[str],
    rendered: str,
    *,
    begin: str,
    end: str,
    adopt: bool = False,
) -> Tuple[str, bool]:
    """Build the new file content.

    Returns (content, needs_adoption). needs_adoption is True when the existing
    file has hand-written content and no sentinels, which requires its own
    approval before we overwrite it.
    """
    if begin in rendered or end in rendered:
        raise TemplateError("the issue template contains a sentinel line of its own")
    body = rendered if rendered.endswith("\n") else rendered + "\n"
    block = f"{begin}\n{body}{end}\n"

    if existing is None:
        return block, False

    split = split_managed(existing, begin, end)
    if not split.is_managed:
        split = split_managed(existing, *OLD_SENTINELS)

    if split.is_managed:
        return split.before + block + split.after, False

    if is_default_issue(existing):
        # Distro default. Replace it outright; nothing of value is lost.
        return block, False

    if not adopt:
        return existing, True

    # Adoption: keep what the human wrote, below our block, so nothing is lost.
    preserved = existing if existing.endswith("\n") else existing + "\n"
    return block + preserved, False


def escape_backslashes(text: str) -> str:
    r"""Escape backslashes so getty does not expand them.

    getty expands \m, \r, \s, \n, \l and others in /etc/issue, which leaks kernel
    version and hostname to an unauthenticated viewer. sshd does NOT expand them
    in /etc/issue.net. The same bytes therefore behave differently in the two
    files this tool writes, which is exactly the sort of asymmetry that ships a
    disclosure bug. Escape by default.
    """
    return text.replace("\\", "\\\\")


def read_by_getty(path: str) -> bool:
    """Whether getty shows this file and expands its backslash sequences."""
    return path == "/etc/issue" or path.startswith("/etc/issue.d/")


def missing_phrases(rendered: str, required: List[str]) -> List[str]:
    """Required phrases absent from the rendered banner.

    Cheap insurance against a template edit that silently drops wording a
    compliance scanner checks for. Empty list means nothing is configured.
    """
    return [phrase for phrase in required if phrase not in rendered]


def banner_effective(sshd_banner: Optional[str], path: str) -> bool:
    """Whether sshd will actually display the file we wrote.

    Writing /etc/issue.net with no `Banner` directive set means the banner exists
    and is never shown. Report that rather than claiming success.
    """
    if not sshd_banner or sshd_banner in ("none", "None"):
        return False
    return sshd_banner == path
