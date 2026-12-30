"""Template parsing, validation, and compilation to POSIX shell.

The renderer has to run on the target at login, where there is no Python. So the
control node compiles the template into a POSIX shell script once, at push time,
and the target only executes it. Parsing costs nothing at login.

Two backends share one AST:

  compile_shell()   for motd.tmpl, executed on the target
  render_python()   for issue.tmpl, rendered statically on the control node

Validation is deliberately strict. An unknown field is a load-time error, not a
blank at render time, because a silently empty banner field is the kind of defect
nobody notices for months.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from dataclasses import field as dc_field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import fields
from .errors import TemplateError

TAG_RE = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)

# {{ field | filter:arg | filter }}
FILTER_RE = re.compile(r"([A-Za-z_]+)(?::(.*))?$")

DIRECTIVE_IF = re.compile(r"^#\s*if\s+(?P<neg>not\s+)?(?P<name>[A-Za-z0-9_.]+)\s*$")
DIRECTIVE_ELSE = re.compile(r"^#\s*else\s*$")
DIRECTIVE_ENDIF = re.compile(r"^#\s*endif\s*$")
DIRECTIVE_EACH = re.compile(
    r"^#\s*each\s+(?P<name>[A-Za-z0-9_.]+)\s+as\s+(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s*$"
)
DIRECTIVE_ENDEACH = re.compile(r"^#\s*endeach\s*$")

KNOWN_FILTERS = {"default", "pad", "warn", "upper", "lower"}


# ---------------------------------------------------------------------------
# AST
# ---------------------------------------------------------------------------


@dataclass
class Node:
    line: int = 0


@dataclass
class Text(Node):
    value: str = ""


@dataclass
class Expr(Node):
    name: str = ""
    filters: List[Tuple[str, Optional[str]]] = dc_field(default_factory=list)


@dataclass
class If(Node):
    name: str = ""
    negate: bool = False
    body: List[Node] = dc_field(default_factory=list)
    orelse: List[Node] = dc_field(default_factory=list)


@dataclass
class Each(Node):
    name: str = ""
    alias: str = ""
    body: List[Node] = dc_field(default_factory=list)


@dataclass
class Template:
    nodes: List[Node]
    source: str
    origin: str

    def referenced(self) -> List[str]:
        """Every field name the template touches, loop aliases resolved."""
        found: List[str] = []

        def walk(nodes: Sequence[Node], alias_map: Dict[str, str]) -> None:
            for node in nodes:
                if isinstance(node, Expr):
                    found.append(_resolve_alias(node.name, alias_map))
                elif isinstance(node, If):
                    found.append(_resolve_alias(node.name, alias_map))
                    walk(node.body, alias_map)
                    walk(node.orelse, alias_map)
                elif isinstance(node, Each):
                    found.append(node.name)
                    walk(node.body, {**alias_map, node.alias: node.name})

        walk(self.nodes, {})
        # dict.fromkeys preserves first-seen order
        return list(dict.fromkeys(found))


def _resolve_alias(name: str, alias_map: Dict[str, str]) -> str:
    head, _, tail = name.partition(".")
    if head in alias_map and tail:
        return f"{alias_map[head]}.{tail}"
    return name


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def parse(source: str, origin: str = "<template>") -> Template:
    tokens = _tokenize(source, origin)
    nodes, index = _parse_block(tokens, 0, origin, terminators=())
    if index != len(tokens):
        tok = tokens[index]
        raise TemplateError(
            f"{origin}:{tok['line']}: unexpected {tok['raw']!r} with no matching opener"
        )
    return Template(nodes=nodes, source=source, origin=origin)


def _tokenize(source: str, origin: str) -> List[Dict[str, Any]]:
    tokens: List[Dict[str, Any]] = []
    pos = 0
    for match in TAG_RE.finditer(source):
        if match.start() > pos:
            literal = source[pos : match.start()]
            tokens.append(
                {"kind": "text", "value": literal, "line": source[:pos].count("\n") + 1}
            )
        inner = match.group(1).strip()
        line = source[: match.start()].count("\n") + 1
        tokens.append({"kind": "tag", "value": inner, "line": line, "raw": match.group(0)})
        pos = match.end()
    if pos < len(source):
        tokens.append(
            {"kind": "text", "value": source[pos:], "line": source[:pos].count("\n") + 1}
        )

    # A directive alone on a line should not leave a blank line behind.
    return _strip_directive_lines(tokens)


def _strip_directive_lines(tokens: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    for index, tok in enumerate(tokens):
        if tok["kind"] != "tag":
            continue
        value = tok["value"]
        if not (value.startswith("#") or value.startswith("!")):
            continue

        before = tokens[index - 1] if index > 0 else None
        after = tokens[index + 1] if index + 1 < len(tokens) else None
        before_ok = before is None or (
            before["kind"] == "text" and _at_line_start(tokens, index - 1)
        )
        after_ok = after is not None and after["kind"] == "text" and after["value"].startswith("\n")

        if before_ok and after_ok:
            if before is not None:
                before["value"] = re.sub(r"[ \t]*$", "", before["value"])
            after["value"] = after["value"][1:]
            tok["own_line"] = True
    return tokens


def _at_line_start(tokens: List[Dict[str, Any]], index: int) -> bool:
    """Whether only blanks stand between the last line break and the end of this text."""
    line = tokens[index]["value"].rpartition("\n")
    if line[2].strip(" \t"):
        return False
    # Without a line break, the line starts in the token before: "{{ a }} {{# endif }}".
    return bool(line[1]) or index == 0 or bool(tokens[index - 1].get("own_line"))


def _parse_block(
    tokens: List[Dict[str, Any]], index: int, origin: str, terminators: Sequence[str]
) -> Tuple[List[Node], int]:
    nodes: List[Node] = []

    while index < len(tokens):
        tok = tokens[index]

        if tok["kind"] == "text":
            if tok["value"]:
                nodes.append(Text(value=tok["value"], line=tok["line"]))
            index += 1
            continue

        value = tok["value"]
        line = tok["line"]

        if value.startswith("!"):
            index += 1
            continue

        if value.startswith("#"):
            if DIRECTIVE_ENDIF.match(value):
                if "endif" not in terminators:
                    raise TemplateError(f"{origin}:{line}: endif without if")
                return nodes, index
            if DIRECTIVE_ENDEACH.match(value):
                if "endeach" not in terminators:
                    raise TemplateError(f"{origin}:{line}: endeach without each")
                return nodes, index
            if DIRECTIVE_ELSE.match(value):
                if "else" not in terminators:
                    raise TemplateError(f"{origin}:{line}: else outside an if block")
                return nodes, index

            match_if = DIRECTIVE_IF.match(value)
            if match_if:
                body, index = _parse_block(
                    tokens, index + 1, origin, terminators=("endif", "else")
                )
                orelse: List[Node] = []
                if index >= len(tokens):
                    raise TemplateError(f"{origin}:{line}: if block is never closed")
                if DIRECTIVE_ELSE.match(tokens[index]["value"]):
                    orelse, index = _parse_block(
                        tokens, index + 1, origin, terminators=("endif",)
                    )
                if index >= len(tokens):
                    raise TemplateError(f"{origin}:{line}: if block is never closed")
                nodes.append(
                    If(
                        name=match_if.group("name"),
                        negate=bool(match_if.group("neg")),
                        body=body,
                        orelse=orelse,
                        line=line,
                    )
                )
                index += 1
                continue

            match_each = DIRECTIVE_EACH.match(value)
            if match_each:
                body, index = _parse_block(
                    tokens, index + 1, origin, terminators=("endeach",)
                )
                if index >= len(tokens):
                    raise TemplateError(f"{origin}:{line}: each block is never closed")
                nodes.append(
                    Each(
                        name=match_each.group("name"),
                        alias=match_each.group("alias"),
                        body=body,
                        line=line,
                    )
                )
                index += 1
                continue

            raise TemplateError(
                f"{origin}:{line}: unrecognised directive {value!r}. "
                "Expected one of: if, else, endif, each, endeach."
            )

        nodes.append(_parse_expr(value, line, origin))
        index += 1

    if terminators:
        raise TemplateError(f"{origin}: unclosed block, expected {terminators[0]}")
    return nodes, index


def _parse_expr(value: str, line: int, origin: str) -> Expr:
    parts = _split_pipes(value)
    name = parts[0].strip()
    if not name:
        raise TemplateError(f"{origin}:{line}: empty expression")
    if not re.match(r"^[A-Za-z0-9_.]+$", name):
        raise TemplateError(f"{origin}:{line}: invalid field name {name!r}")

    filters: List[Tuple[str, Optional[str]]] = []
    for raw in parts[1:]:
        raw = raw.strip()
        match = FILTER_RE.match(raw)
        if not match:
            raise TemplateError(f"{origin}:{line}: malformed filter {raw!r}")
        fname, arg = match.group(1), match.group(2)
        if fname not in KNOWN_FILTERS:
            raise TemplateError(
                f"{origin}:{line}: unknown filter {fname!r}. "
                f"Known filters: {', '.join(sorted(KNOWN_FILTERS))}"
            )
        if arg is not None:
            arg = arg.strip()
            if len(arg) >= 2 and arg[0] == arg[-1] and arg[0] in "\"'":
                arg = arg[1:-1]
        if fname == "pad":
            if arg is None or not arg.isdigit():
                raise TemplateError(f"{origin}:{line}: pad requires a width, e.g. pad:20")
        if fname == "default" and arg is None:
            raise TemplateError(
                f'{origin}:{line}: default requires a value, e.g. default:"n/a"'
            )
        filters.append((fname, arg))

    return Expr(name=name, filters=filters, line=line)


def _split_pipes(value: str) -> List[str]:
    """Split on | but not inside quotes, so default:"a|b" survives."""
    parts: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    for char in value:
        if quote:
            if char == quote:
                quote = None
            buf.append(char)
            continue
        if char in "\"'":
            quote = char
            buf.append(char)
            continue
        if char == "|":
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(char)
    parts.append("".join(buf))
    return parts


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def validate(
    template: Template,
    *,
    meta_ok: Sequence[str] = (),
    issue_mode: bool = False,
) -> None:
    """Reject unknown fields, and in issue mode reject anything not meta.*.

    meta_ok lists operator-defined inventory vars, which are legitimate meta.*
    names the registry cannot know about ahead of time.
    """
    origin = template.origin
    problems: List[str] = []

    def check(name: str, line: int, in_loop: Optional[str]) -> None:
        if in_loop and name.startswith(in_loop + "."):
            suffix = name[len(in_loop) + 1 :]
            allowed = fields.LIST_FIELDS.get(in_loop, ())
            if suffix not in allowed:
                problems.append(
                    f"{origin}:{line}: {name!r} is not a member of {in_loop}. "
                    f"Available: {', '.join(allowed)}"
                )
            return

        if fields.is_meta_var(name):
            known_meta = name in fields.REGISTRY or name[5:] in meta_ok
            if not known_meta:
                problems.append(
                    f"{origin}:{line}: unknown field {name!r}. "
                    f"meta.* values come from inventory 'vars'; "
                    f"none named {name[5:]!r} is defined."
                )
                return
        elif name not in fields.REGISTRY:
            problems.append(
                f"{origin}:{line}: unknown field {name!r}. "
                "Run 'linux-motd fields' for the full list."
            )
            return

        if issue_mode:
            field = fields.REGISTRY.get(name)
            allowed = field.issue_ok if field else fields.is_meta_var(name)
            if not allowed:
                problems.append(
                    f"{origin}:{line}: {name!r} is not permitted in a pre-auth banner. "
                    "Everything in /etc/issue and /etc/issue.net is visible to an "
                    "unauthenticated viewer, so only meta.* policy fields are allowed."
                )

    def walk(nodes: Sequence[Node], in_loop: Optional[str], alias: Optional[str]) -> None:
        for node in nodes:
            if isinstance(node, Expr):
                name = node.name
                if alias and name.startswith(alias + "."):
                    name = in_loop + "." + name[len(alias) + 1 :]
                check(name, node.line, in_loop)
                _validate_filters(node, origin, problems, in_loop, alias)
            elif isinstance(node, If):
                name = node.name
                if alias and name.startswith(alias + "."):
                    name = in_loop + "." + name[len(alias) + 1 :]
                check(name, node.line, in_loop)
                walk(node.body, in_loop, alias)
                walk(node.orelse, in_loop, alias)
            elif isinstance(node, Each):
                if node.name not in fields.LIST_FIELDS:
                    problems.append(
                        f"{origin}:{node.line}: {node.name!r} is not a list and cannot "
                        f"be iterated. Iterable fields: "
                        f"{', '.join(sorted(fields.LIST_FIELDS))}"
                    )
                    continue
                if issue_mode:
                    problems.append(
                        f"{origin}:{node.line}: loops are not permitted in a pre-auth "
                        "banner."
                    )
                    continue
                walk(node.body, node.name, node.alias)

    walk(template.nodes, None, None)

    if problems:
        raise TemplateError("\n".join(problems))


def _validate_filters(
    node: Expr,
    origin: str,
    problems: List[str],
    in_loop: Optional[str],
    alias: Optional[str],
) -> None:
    for fname, _arg in node.filters:
        if fname != "warn":
            continue
        name = node.name
        if in_loop and alias and name.startswith(alias + "."):
            suffix = name[len(alias) + 1 :]
            key = fields.LIST_THRESHOLDS.get(f"{in_loop}.{suffix}")
            if key is None:
                problems.append(
                    f"{origin}:{node.line}: 'warn' on {name!r} has no configured "
                    "threshold, so it can never trigger."
                )
            continue
        field = fields.REGISTRY.get(name)
        if field is None or field.threshold is None:
            problems.append(
                f"{origin}:{node.line}: 'warn' on {name!r} has no configured "
                "threshold, so it can never trigger. Remove the filter or pick a "
                "field with one."
            )


def required_phrases_present(rendered: str, phrases: Sequence[str]) -> List[str]:
    """Return the phrases missing from rendered output."""
    return [p for p in phrases if p not in rendered]


# ---------------------------------------------------------------------------
# Shell backend
# ---------------------------------------------------------------------------


def compile_shell(template: Template) -> str:
    """Compile to POSIX shell. The result is the body of linux-motd-render."""
    out: List[str] = []
    _emit_block(template.nodes, out, indent=0, alias=None, listname=None)
    return "\n".join(out) + "\n"


def _emit_block(
    nodes: Sequence[Node],
    out: List[str],
    indent: int,
    alias: Optional[str],
    listname: Optional[str],
) -> None:
    pad = "  " * indent
    buffer: List[Node] = []

    def flush() -> None:
        if not buffer:
            return
        fmt_parts: List[str] = []
        args: List[str] = []
        for node in buffer:
            if isinstance(node, Text):
                fmt_parts.append(_printf_escape(node.value))
            else:
                fmt_parts.append("%s")
                args.append(_shell_expr(node, alias, listname))
        fmt = "".join(fmt_parts)
        # Text that begins with a dash would be read as an option.
        dashes = "-- " if fmt.startswith("-") else ""
        line = f"{pad}printf {dashes}'{_sq(fmt)}'"
        if args:
            line += " " + " ".join(args)
        out.append(line)
        buffer.clear()

    for node in nodes:
        if isinstance(node, (Text, Expr)):
            buffer.append(node)
            continue

        flush()

        if isinstance(node, If):
            var = _shell_var_for(node.name, alias, listname)
            test = "! _lm_true" if node.negate else "_lm_true"
            out.append(f'{pad}if {test} "${{{var}:-}}"; then')
            if node.body:
                _emit_block(node.body, out, indent + 1, alias, listname)
            else:
                out.append(f"{pad}  :")  # an empty branch is a syntax error
            if node.orelse:
                out.append(f"{pad}else")
                _emit_block(node.orelse, out, indent + 1, alias, listname)
            out.append(f"{pad}fi")
            continue

        if isinstance(node, Each):
            members = fields.LIST_FIELDS[node.name]
            list_var = fields.shell_var(node.name)
            read_vars = " ".join(f"lm_{node.alias}_{m}" for m in members)
            out.append(f'{pad}printf \'%s\\n\' "${{{list_var}:-}}" | while IFS=\'|\' \\')
            out.append(f"{pad}  read -r {read_vars}; do")
            out.append(f'{pad}  [ -n "${{lm_{node.alias}_{members[0]}:-}}" ] || continue')
            _emit_block(node.body, out, indent + 1, node.alias, node.name)
            out.append(f"{pad}done")
            continue

    flush()


def _shell_var_for(name: str, alias: Optional[str], listname: Optional[str]) -> str:
    if alias and name.startswith(alias + "."):
        suffix = name[len(alias) + 1 :]
        return f"lm_{alias}_{suffix}"
    return fields.shell_var(name)


def _shell_expr(node: Expr, alias: Optional[str], listname: Optional[str]) -> str:
    var = _shell_var_for(node.name, alias, listname)
    expr = f'"${{{var}:-}}"'

    for fname, arg in node.filters:
        if fname == "default":
            expr = f"\"$(_lm_def {expr} '{_sq(arg or '')}')\""
        elif fname == "pad":
            expr = f'"$(_lm_pad {expr} {arg})"'
        elif fname == "upper":
            expr = f'"$(_lm_upper {expr})"'
        elif fname == "lower":
            expr = f'"$(_lm_lower {expr})"'
        elif fname == "warn":
            key = _threshold_key(node.name, alias, listname)
            expr = f"\"$(_lm_warn {expr} '{_sq(key)}')\""
    return expr


def _threshold_key(name: str, alias: Optional[str], listname: Optional[str]) -> str:
    if alias and listname and name.startswith(alias + "."):
        suffix = name[len(alias) + 1 :]
        return fields.LIST_THRESHOLDS.get(f"{listname}.{suffix}", "")
    field = fields.REGISTRY.get(name)
    return field.threshold if field and field.threshold else ""


def _printf_escape(text: str) -> str:
    """Escape literal text for use inside a POSIX printf format string."""
    text = text.replace("\\", "\\\\")
    text = text.replace("%", "%%")
    text = text.replace("\n", "\\n")
    text = text.replace("\t", "\\t")
    return text


def _sq(text: str) -> str:
    """Escape for a single-quoted shell string."""
    return text.replace("'", "'\\''")


# ---------------------------------------------------------------------------
# Python backend, used for /etc/issue and for tests
# ---------------------------------------------------------------------------


def render_python(template: Template, context: Dict[str, Any]) -> str:
    out: List[str] = []
    _render_nodes(template.nodes, context, out, alias=None, item=None)
    return "".join(out)


def _render_nodes(
    nodes: Sequence[Node],
    context: Dict[str, Any],
    out: List[str],
    alias: Optional[str],
    item: Optional[Dict[str, Any]],
) -> None:
    for node in nodes:
        if isinstance(node, Text):
            out.append(node.value)
        elif isinstance(node, Expr):
            out.append(_apply_filters(node, _lookup(node.name, context, alias, item)))
        elif isinstance(node, If):
            value = _lookup(node.name, context, alias, item)
            truthy = _truthy(value)
            if node.negate:
                truthy = not truthy
            _render_nodes(node.body if truthy else node.orelse, context, out, alias, item)
        elif isinstance(node, Each):
            for entry in context.get(node.name) or []:
                _render_nodes(node.body, context, out, node.alias, entry)


def _lookup(
    name: str, context: Dict[str, Any], alias: Optional[str], item: Optional[Dict[str, Any]]
) -> Any:
    if alias and item is not None and name.startswith(alias + "."):
        return item.get(name[len(alias) + 1 :], "")
    return context.get(name, "")


def _truthy(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    text = str(value).strip()
    return text not in ("", "0", "false", "False", "no")


def _apply_filters(node: Expr, value: Any) -> str:
    text = "" if value is None else str(value)
    for fname, arg in node.filters:
        if fname == "default" and not text:
            text = arg or ""
        elif fname == "pad":
            text = text.ljust(int(arg or 0))
        elif fname == "upper":
            text = text.upper()
        elif fname == "lower":
            text = text.lower()
        # warn is a no-op in the Python backend: /etc/issue is never coloured.
    return text
