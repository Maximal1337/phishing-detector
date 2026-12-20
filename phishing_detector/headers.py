"""Mail headers that Python's email library can't read, or reads in a way that hides part of the mail.

The library alone reads every header first, and what it finds in an ordinary one stays. It needs help when it crashes
(hundreds of nested brackets, a parameter "charset*" without a value, an unknown charset in a parameter), when a bracket
is never closed (it takes the rest of the header for a comment), and when a Content-Type is written unusually.
Then the header is rewritten and read once more:

1. a boundary gets its quotes (before the first reading):  boundary=a=b             ->  boundary="a=b"
2. comments and lone brackets become spaces:               base64 (x) (((           ->  base64
3. parameters that crash the library are repaired:         charset*                 ->  charset
                                                           name*=nonsense''x        ->  name*=utf-8''x
4. a Content-Type is written the usual way:                text / html charset=a    ->  text/html; charset=a

Two things stay an error, so the scan ends with a 500: a type or an encoding that crashes the library even after that, and
a multipart whose header crashed the library and in which no parts were found. A score of 0 would call an unread mail
harmless. (An address or a subject that can't be read counts as missing: parser.py.)
"""

from __future__ import annotations

import re
from contextlib import suppress
from email.errors import NoBoundaryInMultipartDefect, StartBoundaryNotFoundDefect
from email.message import Message
from email.policy import EmailPolicy
from functools import lru_cache

# Step 1. A boundary without quotes: up to a space, a semicolon or the end, without the commas there. The library would
# stop at a sign such as "=". The first group steps over "quoted strings", so a boundary= inside one doesn't count.
_BARE_BOUNDARY = re.compile(
    r"""\A((?:[^"]|"[^"]*")*?[;\s]boundary=)([\w.+=/:?'*@,-]*[\w.+=/:?'*@-])(?=,*(?:[\s;]|$))""", re.IGNORECASE
)
# Step 2. A header in pieces: a "quoted string", an escaped character, a run of ordinary text, or one character.
_PIECE = re.compile(r'"(?:\\.|[^"\\])*+"|\\.|[^\\"()]+|.', re.DOTALL)
_COMMENT_PIECE = re.compile(r"\\.|[^\\()]+|.", re.DOTALL)  # inside a (comment) a quote is ordinary text
# Step 3. A "*" at the end of the header, a section number too long for int(), and the charset in name*=charset'language'x.
_BROKEN_SECTION = re.compile(r"(?<!\*)\*+$|\*\d{4,}")
_PARAMETER_CHARSET = re.compile(r"(\*\s*+=\s*+\"?+)[^'\";*=]*+(?=')")
# Step 4. A Content-Type up to its parameters; the groups are the first "type / subtype", perhaps in quotes.
_MIME_TYPE = re.compile(r"[\s;]*+[^;]*?(?<![\w.+-])([\w.+-]+)\"?\s*/\s*\"?([\w.+-]+)\"?")


def without_comments(header: str) -> str:
    """A header with a space for each (comment). "(quoted)" stays; a bracket or quote never closed is a space too."""
    for inside in (_COMMENT_PIECE, _PIECE):  # if a bracket is never closed, quotes count after it as well
        kept: list[str] = []
        opened: list[int] = []  # how much was kept before each bracket that is still open
        position = 0
        while position < len(header):
            piece = (inside if opened else _PIECE).match(header, position)[0]
            position += len(piece)
            if piece == ")" and opened:
                del kept[opened.pop() :]
                continue
            kept.append(" " if piece in ("(", '"') else piece)
            if piece == "(":
                opened.append(len(kept))
        if not opened:
            break
    return "".join(kept)


def _cleaned(header: str) -> str:
    """Steps 2 and 3."""
    return _PARAMETER_CHARSET.sub(r"\1utf-8", _BROKEN_SECTION.sub("", without_comments(header)))


def _usual_type(content_type: str) -> str:
    """Steps 2 to 4."""
    cleaned = _cleaned(content_type)
    first = _MIME_TYPE.match(cleaned)
    if not first:
        return cleaned
    rest = cleaned[first.end() :]
    usual = f"{first[1]}/{first[2]}; {rest}"
    # The library calls "a/b/c" and "; a/b" a text. That is better than a type that isn't looked into. A multipart
    # without a boundary stays a multipart: type_of() sees that its parts weren't found.
    is_text = rest.lstrip().startswith("/") or cleaned.lstrip().startswith(";")
    looked_into = _is_readable(usual) or first[1].lower() == "multipart"
    return usual if looked_into or not is_text else cleaned


def _is_readable(content_type: str) -> bool:
    """Whether this Content-Type says: a text that isn't an attachment, a forwarded mail, or a multipart with a boundary."""
    part = Message()
    part["Content-Type"] = content_type
    written = content_type.partition(";")[0].strip().lower()  # the library calls all it can't read "text/plain"
    if written in ("text/plain", "text/html"):
        return not part.get_filename()
    if written == "message/rfc822":
        return True
    return written.startswith("multipart/") and written.count("/") == 1 and bool(part.get_boundary())


class _Policy(EmailPolicy):
    @lru_cache(maxsize=4)  # the library asks for the same header about ten times for each part
    def header_fetch_parse(self, name, value):
        header = self._read(name, value)
        header._parse_tree = None  # about 1 MB for each KB of a long header, needed only to write a mail
        return header

    def _read(self, name, value):
        read = super().header_fetch_parse
        is_type = name.lower() == "content-type"
        rewritten = _usual_type if is_type else _cleaned
        if is_type:
            value = _BARE_BOUNDARY.sub(r'\1"\2"', value)
        try:
            header = read(name, value)
        except Exception:  # the library raises many kinds here
            return read(name, rewritten(value))  # if this fails too, the error stands

        bracket_left_open = any("inside comment" in str(defect) for defect in header.defects)
        unreadable = is_type and not _is_readable(str(header))
        if not bracket_left_open and not unreadable:
            return header
        again = rewritten(value)
        if is_type and not _is_readable(again):
            return header  # no better: an image, a text with a file name, or no type at all
        with suppress(Exception):
            return read(name, again)
        return header


POLICY = _Policy()


def type_of(part: Message) -> str:
    """The type of a part. For a multipart in which no parts were found, what the library alone says of its header.

    That may be the error that the header was rewritten for.
    """
    if any(isinstance(d, (NoBoundaryInMultipartDefect, StartBoundaryNotFoundDefect)) for d in part.defects):
        written = next(value for name, value in part.raw_items() if name.lower() == "content-type")
        part = Message()
        part["Content-Type"] = str(EmailPolicy().header_fetch_parse("Content-Type", written))
    return part.get_content_type()
