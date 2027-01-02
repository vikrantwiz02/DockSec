"""Redact secret-looking values from a Compose file before it is sent to an LLM.

:func:`docksec.redact.redact_content` reads one line at a time. In YAML, a value
can continue on the next lines, and one line can hold several values, so a line
does not show where a secret ends. Here the YAML parser does: it gives the exact
position of every value, and only that part of the text is replaced. Everything
else, including the number of lines, stays as it is in the file.
"""

import re
import warnings
from typing import Any, Dict, List, Set, Tuple

from ruamel.yaml import YAML
from ruamel.yaml.nodes import MappingNode, ScalarNode, SequenceNode
from ruamel.yaml.tokens import ScalarToken

from docksec.redact import (
    _QUOTED,
    _SECRET_OPTION,
    REDACTED,
    _is_argument_placeholder,
    _is_placeholder,
    is_redactable_env_key,
    redact_content,
)

# KEY=value as one item of a list. The whole rest of the item is the value.
_ASSIGNMENT = re.compile(r"(?P<lead>\s*(?P<key>[A-Za-z_][\w.-]*)=)(?P<val>.*)", re.DOTALL)
# An option whose value is the next item of the list: --requirepass, hunter2
_OPTION = re.compile(_SECRET_OPTION, re.IGNORECASE)

# A private key. Its lines can be separate items of a list, or separate comments.
_PRIVATE_KEY = re.compile(
    r"(?<=PRIVATE KEY-----)(?:(?!-----BEGIN ).)*?(?=-----END [A-Z ]*PRIVATE KEY-----)", re.DOTALL
)
_KEY_TEXT = re.compile(r"[\w+/=]+")

_LINE_BREAK = re.compile(r"\r\n?")
# Lines that hold only a comment, or the comment at the end of a line. The parser
# also accepts one without a space before it, as in "a,#b".
_COMMENT = re.compile(r"^[ \t]*#.*(?:\n[ \t]*#.*)*|#.*", re.MULTILINE)
# A word that starts with a quote which is not closed, once all others are removed.
_OPEN_QUOTE = re.compile(r"(?:^|[\s=])[\"']")
# The comment right after a value.
_NEXT_COMMENT = re.compile(r"\A([ \t]+#).*")
_COMMENT_MARK = re.compile(r"([ \t]*#*)(.*)", re.DOTALL)


def redact_compose_content(content: str) -> Tuple[str, int]:
    """Mask secret-looking values in a Compose file. Returns (redacted_text, count).

    Raises ValueError if content is not valid YAML, because then nothing shows
    where a secret ends. The error does not quote the content. Every line break
    in the result is a newline.
    """
    content = _LINE_BREAK.sub("\n", content)
    # The header line that stays is masked below. "n" also keeps an escaped \n valid.
    content = _PRIVATE_KEY.sub(lambda match: _KEY_TEXT.sub("n", match.group()), content)
    try:
        return _redact_yaml(content)
    except Exception:  # ruamel raises several unrelated types for invalid YAML.
        raise ValueError("the file is not valid YAML") from None


def _redact_yaml(content: str) -> Tuple[str, int]:
    masks: Dict[int, str] = {}
    seen: Set[int] = set()
    listed: Set[int] = set()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # An anchor that is defined twice.
        # A list, because the id of a node can be used again once it is gone.
        for root in list(_parser().compose_all(content)):
            _find_secrets(root, masks, seen, listed)
        tokens = [token for token in _parser().scan(content) if isinstance(token, ScalarToken)]

    parts: List[str] = []
    count = position = 0
    open_quote = False
    for token in tokens:
        start, end = token.start_mark.index, token.end_mark.index
        source = content[start:end]
        if end in masks:
            text, found = _mask(source, token.style, masks[end])
        else:
            text, found = _redact_value(source, token.style, token.value)
        between, found_between = _redact_between(content[position:start], open_quote)
        # In KEY="a #b", YAML reads #b" as a comment, but it is a part of the secret.
        open_quote = False
        if not token.style and _OPEN_QUOTE.search(re.sub(_QUOTED, "", token.value)):
            line_end = content.find("\n", start)
            line = content[start:line_end if line_end >= 0 else None]
            open_quote = bool(found or redact_content(line)[1])
            found = max(found, int(open_quote))
        parts += [between, text]
        count += found + found_between
        position = end
    rest, found = _redact_between(content[position:], open_quote)
    return "".join(parts) + rest, count + found


def _parser() -> YAML:
    # The C parser gives no position in the text.
    return YAML(typ="safe", pure=True)


def _mask_all(node: Any, masks: Dict[int, str], listed: Set[int]) -> None:
    """Collect a value, or every value of a list.

    A mapping is left out, because its key can be a name: a service can be
    called "auth".
    """
    if isinstance(node, ScalarNode):
        if not _is_placeholder(node.value):
            masks[node.end_mark.index] = ""
    elif isinstance(node, SequenceNode) and id(node) not in listed:
        listed.add(id(node))
        for item in node.value:
            _mask_all(item, masks, listed)


def _find_secrets(node: Any, masks: Dict[int, str], seen: Set[int], listed: Set[int]) -> None:
    """Collect the values to mask: where each one ends, and the text to keep before it.

    seen and listed hold the nodes that are done, since an alias repeats a node.
    """
    if id(node) in seen:
        return
    seen.add(id(node))

    if isinstance(node, ScalarNode):  # An item of a list, or a key.
        assignment = _ASSIGNMENT.fullmatch(node.value)
        if (
            assignment
            and is_redactable_env_key(assignment.group("key"))
            and not _is_placeholder(assignment.group("val"))
        ):
            # The same node can be masked completely where an alias repeats it.
            masks.setdefault(node.end_mark.index, assignment.group("lead").strip())

    elif isinstance(node, MappingNode):
        for key, value in node.value:
            name = key.value if isinstance(key, ScalarNode) else ""
            # The items of "secrets" are names.
            if is_redactable_env_key(name) and (isinstance(value, ScalarNode) or name != "secrets"):
                _mask_all(value, masks, listed)
            _find_secrets(key, masks, seen, listed)
            if not isinstance(value, ScalarNode):
                _find_secrets(value, masks, seen, listed)

    elif isinstance(node, SequenceNode):
        after_option = False
        for item in node.value:
            text = item.value if isinstance(item, ScalarNode) else ""
            if after_option and not text.startswith("--") and not _is_argument_placeholder(text):
                masks[item.end_mark.index] = ""
            _find_secrets(item, masks, seen, listed)
            after_option = _OPTION.fullmatch(text) is not None


def _mask(source: str, style: Any, lead: str) -> Tuple[str, int]:
    """The marker in place of source, on as many lines. Returns (text, count)."""
    quote = style if lead and style in ("'", '"') else ""
    comment, count = "", 0
    if style in ("|", ">"):  # The comment after the | is not a part of the value.
        _, hash_sign, note = source.partition("\n")[0].partition(" #")
        comment, count = _redact_between(hash_sign + note)
    return _pad(f"{quote}{lead}{REDACTED}{quote}{comment}", source), count + 1


def _pad(text: str, source: str) -> str:
    """Add the line breaks that text has less than source."""
    return text + "\n" * (source.count("\n") - text.count("\n"))


def _redact_value(source: str, style: Any, value: str) -> Tuple[str, int]:
    """Mask the secrets inside a value whose key does not look secret, such as a URL."""
    header, line_break, body = source.partition("\n") if style in ("|", ">") else ("", "", source)
    header, count = _redact_between(header)
    if style == "|":
        body, found = _redact_text(body)
        return header + line_break + body, count + found

    # YAML joins the lines of any other value and decodes its escapes, so read it
    # both ways. If they do not agree on what is secret, mask all of it.
    by_line, found_by_line = redact_content(body)
    joined, found = redact_content(value)
    if not found and not found_by_line:
        return header + line_break + body, count
    if _words(by_line, style) == joined.split():
        return header + line_break + by_line, count + found
    return _mask(source, style, "")


def _words(text: str, style: Any) -> List[str]:
    if style in ("'", '"'):
        text = text[1:-1]
    return text.replace("''", "'").split() if style == "'" else text.split()


def _redact_between(text: str, open_quote: bool = False) -> Tuple[str, int]:
    """Mask the secrets in the text between two values: comments, and names of anchors."""
    parts, count, position = [], 0, 0
    if open_quote:
        text = _NEXT_COMMENT.sub(rf"\1{REDACTED}", text, count=1)
    for match in _COMMENT.finditer(text):
        name, found_name = redact_content(text[position:match.start()])
        comment, found = _redact_comment(match.group())
        parts += [name, comment]
        count += found_name + found
        position = match.end()
    name, found_name = redact_content(text[position:])
    return "".join(parts) + name, count + found_name


def _redact_comment(comment: str) -> Tuple[str, int]:
    lines = [_COMMENT_MARK.fullmatch(line) for line in comment.split("\n")]
    redacted, count = _redact_text("\n".join(line[2] for line in lines if line))
    marks = [line[1] for line in lines if line]
    return "\n".join(map("".join, zip(marks, redacted.split("\n")))), count


def _redact_text(text: str) -> Tuple[str, int]:
    """Mask the secrets in a comment or a literal block.

    It can hold YAML or JSON itself. A script can look like YAML too, so the text
    is always read line by line as well.
    """
    redacted = text
    try:
        roots = list(_parser().compose_all(text))
        if roots and all(isinstance(root, (MappingNode, SequenceNode)) for root in roots):
            redacted = _redact_yaml(text)[0]
    except Exception:  # Not YAML.
        pass
    redacted = _pad(redact_content(redacted)[0], text)
    return redacted, redacted.count(REDACTED) - text.count(REDACTED)
