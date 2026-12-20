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
# Step 4. A Content-Type up to its parameters; the groups are the first "type / subtype".
_MIME_TYPE = re.compile(r"[^;]*?(?<![\w.+-])([\w.+-]+)\s*/\s*([\w.+-]+)")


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
    return f"{first[1]}/{first[2]}; {cleaned[first.end():]}" if first else cleaned


def _is_readable(content_type: str) -> bool:
    """Whether this Content-Type says: a text that isn't an attachment, or a multipart with a boundary."""
    part = Message()
    part["Content-Type"] = content_type
    written = content_type.partition(";")[0].strip().lower()  # the library calls all it can't read "text/plain"
    if written in ("text/plain", "text/html"):
        return not part.get_filename()
    return written.startswith("multipart/") and written.count("/") == 1 and part.get_boundary() is not None


class _Policy(EmailPolicy):
    def header_fetch_parse(self, name, value):
        read = super().header_fetch_parse
        is_type = name.lower() == "content-type"
        if is_type:
            value = _BARE_BOUNDARY.sub(r'\1"\2"', value)
        try:
            header = read(name, value)
        except Exception:  # the library raises many kinds here
            header = read(name, _cleaned(value))  # if this fails too, the error stands

        bracket_left_open = any("inside comment" in str(defect) for defect in header.defects)
        if is_type:
            if _is_readable(str(header)) and not bracket_left_open:
                return header
            again = _usual_type(value)
            if not _is_readable(again):
                return header  # no better: an image, a text with a file name, or no type at all
        elif bracket_left_open:
            again = _cleaned(value)
        else:
            return header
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
