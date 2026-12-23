"""Write the multipart cases that the Java form parser is tested against, from the real Werkzeug 3.1.9.

The submitted version, a Flask app, read multipart/form-data with Werkzeug. The Java API ports Werkzeug's parser, so
that every byte-level case gives the same fields, files, "invalid form" or "too large". This script runs each case
through Werkzeug the way gunicorn fed the Flask app, once with a body that has readinto (BytesIO) and once with one
that has only read(n) (as gunicorn's Body), stops if the two differ, and writes what Werkzeug gave to
backend/src/test/resources/phishdet/web/multipart/werkzeug-cases.json. Only this script writes that file;
tests/test_multipart_cases.py runs it again in memory and fails if the committed file differs.

    python scripts/make_multipart_cases.py                 write the case file (needs Werkzeug 3.1.9)
    python scripts/make_multipart_cases.py --output PATH   write it to PATH instead

The test runner image has it, from detector_service/requirements.lock. Run it there with the repository read-only and
a folder of yours for the output, then copy the file into place:

    docker run --rm --network none --read-only --tmpfs /tmp:rw,exec --cap-drop ALL \
        --security-opt no-new-privileges --user 10001 -v "$PWD:/repo:ro" -v "$OUT:/out" \
        phishdet-test-runner python /repo/scripts/make_multipart_cases.py --output /out/werkzeug-cases.json

The file holds "werkzeug" (the version), "limits" (the limits every case runs with) and "cases". Each case has:
- "name": a short unique description;
- "content_type": the request's Content-Type header;
- "content_length": true for a request with Content-Length, false for a chunked one (no CONTENT_LENGTH);
- "body": a list of pieces, {"b64": base64 bytes} or {"byte": n, "times": k} for a run of one byte;
- "outcome": "form", "invalid" or "too_large", and the keys for it (the keys that don't apply are null):
  - form: "fields" as [name, value] and "files" as [name, filename, data, content type or null]. They are in
    Werkzeug's MultiDict order: names in order of first appearance, and each name's values in arrival order.
    A name may be null. A value is a string: for a field the text Werkzeug decoded, for a file base64. When it
    is longer than 4096 bytes it is a list of body pieces instead (for a field: of its UTF-8 bytes).
  - invalid: "error", the text of the ValueError that Werkzeug raised. The Flask app's form parser was silent, so
    there the request had no form at all.
  - too_large: "reason", where Werkzeug raised RequestEntityTooLarge (413): "content_length" (the Content-Length
    is over the limit), "body" (a read after 1,048,576 bytes), "buffer" (the decoder's buffer would go over
    500,000 bytes), "field" (a field part's data is over 500,000 bytes; "field" is its name) or "parts" (more than
    10 parts).

The cases: hand-written ones for each rule of the multipart decoder, the form parser, the header parameter parser
and the limits; then seeded random mutations of valid bodies. The output is the same on every run: a fixed seed,
sorted keys, ASCII JSON, LF line ends.
"""

from __future__ import annotations

import argparse
import base64
import importlib.metadata
import io
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import NamedTuple

import werkzeug
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.formparser import FormDataParser
from werkzeug.wrappers import Request

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "backend" / "src" / "test" / "resources" / "phishdet" / "web" / "multipart" / "werkzeug-cases.json"

WERKZEUG = "3.1.9"  # detector_service/requirements.lock: the Java port follows this version's source
MAX_CONTENT_LENGTH = 1_048_576  # 1 MiB, as in the Flask app
MAX_FORM_MEMORY_SIZE = 500_000  # Flask's default, which the Flask app kept
MAX_FORM_PARTS = 10  # the Java limit, to compare the counting (Werkzeug's default is 1,000)
BUFFER_SIZE = 64 * 1024  # MultiPartParser reads the body in pieces of this size
LIMITS = {
    "max_content_length": MAX_CONTENT_LENGTH,
    "max_form_memory_size": MAX_FORM_MEMORY_SIZE,
    "max_form_parts": MAX_FORM_PARTS,
    "buffer_size": BUFFER_SIZE,
}

RUN_MIN = 64  # a run of at least this many equal bytes is written as {"byte", "times"}, so big bodies stay small
LONG_VALUE = 4096  # a field or file value longer than this many bytes is written as body pieces
SEED = 2026  # the random mutations are the same on every run
RANDOM_CASES = 320


class Case(NamedTuple):
    name: str
    content_type: str
    body: bytes
    content_length: bool = True


# Running a case through Werkzeug.


class _LoudFormDataParser(FormDataParser):
    """Werkzeug's form parser, not silent: a ValueError reaches the caller instead of becoming an empty form, so
    the case can say why the form is invalid. Everything else is Werkzeug's own code."""

    def __init__(self, **kwargs):
        super().__init__(silent=False, **kwargs)


class _CaseRequest(Request):
    """Werkzeug's Request with the Flask app's limits (Flask's Request reads them from the app's config)."""

    max_content_length = MAX_CONTENT_LENGTH
    max_form_memory_size = MAX_FORM_MEMORY_SIZE
    max_form_parts = MAX_FORM_PARTS
    form_data_parser_class = _LoudFormDataParser


# Where RequestEntityTooLarge was raised: (file in the werkzeug package, function) -> reason.
_RAISED_IN = {
    ("wsgi.py", "get_input_stream"): "content_length",
    ("wsgi.py", "LimitedStream.on_exhausted"): "body",
    ("sansio/multipart.py", "MultipartDecoder.receive_data"): "buffer",
    ("formparser.py", "MultiPartParser.parse"): "field",
    ("sansio/multipart.py", "MultipartDecoder.next_event"): "parts",
}
_WERKZEUG_DIR = Path(werkzeug.__file__).resolve().parent


def check_werkzeug() -> None:
    """The cases describe one Werkzeug version. (Werkzeug 3.1 has no __version__; the package metadata has it.)"""
    version = importlib.metadata.version("werkzeug")
    if version != WERKZEUG:
        raise RuntimeError(f"Werkzeug {version} is installed; the cases are for {WERKZEUG} "
                           "(detector_service/requirements.lock)")


class _ReadOnlyBody:
    """A body stream with only read(n), like gunicorn 26.2.0's Body (gunicorn/http/body.py). LimitedStream reads
    such a stream with read(n) (werkzeug 3.1.9 wsgi.py:569-578), and a BytesIO with readinto (wsgi.py:544-568).
    Each case runs through both, and they must give the same result."""

    def __init__(self, body: bytes) -> None:
        self._body = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._body.read(size)


def gunicorn_environ(case: Case, stream) -> dict:
    """The WSGI environ gunicorn gives the Flask app, with `stream` as wsgi.input. gunicorn sets
    wsgi.input_terminated, so Werkzeug reads every body through LimitedStream(1,048,576, is_max=True). gunicorn's
    Body.read, like BytesIO, returns the full size asked for until the end, so the 64 KiB reads are the same."""
    environ = {
        "REQUEST_METHOD": "POST",
        "SCRIPT_NAME": "",
        "PATH_INFO": "/",
        "QUERY_STRING": "",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "8000",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "CONTENT_TYPE": case.content_type,
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": stream,
        "wsgi.input_terminated": True,
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    if case.content_length:
        environ["CONTENT_LENGTH"] = str(len(case.body))
    else:
        environ["HTTP_TRANSFER_ENCODING"] = "chunked"  # gunicorn passes the header on; Werkzeug then has no length
    return environ


def _too_large(error: RequestEntityTooLarge) -> tuple[str, str | None]:
    """The reason (the Werkzeug function that raised) and, for a field, the field's name."""
    tb = error.__traceback__
    while tb.tb_next is not None:
        tb = tb.tb_next
    code = tb.tb_frame.f_code
    path = Path(code.co_filename).resolve()
    module = path.relative_to(_WERKZEUG_DIR).as_posix() if path.is_relative_to(_WERKZEUG_DIR) else str(path)
    where = (module, code.co_qualname)
    if where not in _RAISED_IN:
        raise RuntimeError(f"RequestEntityTooLarge from an unknown place: {where}")
    reason = _RAISED_IN[where]
    field = tb.tb_frame.f_locals["current_part"].name if reason == "field" else None
    return reason, field


def werkzeug_result(case: Case) -> dict:
    """What Werkzeug's Request gives for the case: the form, the ValueError, or where the 413 came from. The case
    runs through both of LimitedStream's read paths; a difference stops the generator."""
    result = _werkzeug_once(case, io.BytesIO(case.body))
    other = _werkzeug_once(case, _ReadOnlyBody(case.body))
    if other != result:
        raise RuntimeError(f"case {case.name!r}: readinto gives {result}, read(n) gives {other}")
    return result


def _werkzeug_once(case: Case, stream) -> dict:
    request = _CaseRequest(gunicorn_environ(case, stream))
    result = {"outcome": "form", "reason": None, "field": None, "error": None, "fields": None, "files": None}
    try:
        form, files = request.form, request.files  # only this runs Werkzeug's parser
    except ValueError as error:
        result.update(outcome="invalid", error=str(error))
    except RequestEntityTooLarge as error:
        reason, field = _too_large(error)
        result.update(outcome="too_large", reason=reason, field=field)
    else:
        result["fields"] = [[name, _text_value(value)] for name, value in form.items(multi=True)]
        result["files"] = [
            [name, upload.filename, _data_value(upload.stream.read()), upload.content_type]
            for name, upload in files.items(multi=True)
        ]
    finally:
        request.close()
    return result


# Writing values compactly.

_RUN_RE = re.compile(rb"(.)\1{%d,}" % (RUN_MIN - 1), re.DOTALL)


def pieces(data: bytes) -> list[dict]:
    """Bytes as body pieces: runs of RUN_MIN or more equal bytes as {"byte", "times"}, the rest as base64."""
    out, position = [], 0
    for run in _RUN_RE.finditer(data):
        if run.start() > position:
            out.append({"b64": _b64(data[position : run.start()])})
        out.append({"byte": data[run.start()], "times": run.end() - run.start()})
        position = run.end()
    if position < len(data) or not out:
        out.append({"b64": _b64(data[position:])})
    return out


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _text_value(value: str) -> str | list[dict]:
    encoded = value.encode("utf-8")
    return value if len(encoded) <= LONG_VALUE else pieces(encoded)


def _data_value(data: bytes) -> str | list[dict]:
    return _b64(data) if len(data) <= LONG_VALUE else pieces(data)


# Building bodies.

B = b"frontier"  # the boundary of most hand-written cases
CT = "multipart/form-data; boundary=frontier"
CRLF = b"\r\n"
EML = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: hello\r\n\r\nHi Bob.\r\n"


def disposition(name: bytes | None = b"text", filename: bytes | None = None) -> bytes:
    header = b"Content-Disposition: form-data"
    if name is not None:
        header += b'; name="' + name + b'"'
    if filename is not None:
        header += b'; filename="' + filename + b'"'
    return header


def field(name: bytes | None = b"text", value: bytes = b"hello", *headers: bytes) -> tuple[list[bytes], bytes]:
    return [disposition(name), *headers], value


def upload(
    name: bytes | None = b"email",
    filename: bytes | None = b"m.eml",
    data: bytes = EML,
    content_type: bytes | None = b"message/rfc822",
) -> tuple[list[bytes], bytes]:
    headers = [disposition(name, filename)]
    if content_type is not None:
        headers.append(b"Content-Type: " + content_type)
    return headers, data


def multipart(
    *parts: tuple[list[bytes], bytes],
    boundary: bytes = B,
    nl: bytes = CRLF,
    preamble: bytes = b"",
    epilogue: bytes = b"",
    closing: bytes | None = None,
) -> bytes:
    """preamble, then for each part: --boundary NL, each header NL, NL, data NL; then the closing line
    (default --boundary-- NL) and the epilogue."""
    out = bytearray(preamble)
    for headers, data in parts:
        out += b"--" + boundary + nl
        for header in headers:
            out += header + nl
        out += nl + data + nl
    out += b"--" + boundary + b"--" + nl if closing is None else closing
    out += epilogue
    return bytes(out)


def sized(total: int) -> bytes:
    """A valid body of exactly `total` bytes: one email file filled with "a"."""
    head = multipart(upload(data=b""), closing=b"")[: -len(CRLF)]  # up to where the file data starts
    tail = CRLF + b"--" + B + b"--" + CRLF
    return head + b"a" * (total - len(head) - len(tail)) + tail


def raw(*headers: bytes, data: bytes = b"hello") -> bytes:
    """A body with one part that has exactly these header lines."""
    return multipart((list(headers), data))


def rfc2231(parameters: bytes) -> bytes:
    """A file part's body whose Content-Disposition carries these filename parameters."""
    return raw(b'Content-Disposition: form-data; name="email"; ' + parameters, data=EML)


# Hand-written cases.


def hand_written() -> list[Case]:
    cases: list[Case] = []

    def add(name: str, body: bytes, content_type: str = CT, content_length: bool = True) -> None:
        cases.append(Case(name, content_type, body, content_length))

    # Valid forms of the usual shapes.
    add("a text field", multipart(field()))
    add("an email file with a content type", multipart(upload()))
    add("a text field and an email file", multipart(field(), upload()))
    add("a text field and an email file, chunked", multipart(field(), upload()), content_length=False)
    add("a file without a content type", multipart(upload(content_type=None)))
    add("a file with an empty filename", multipart(upload(filename=b"")))
    add("a file with an empty filename and a text field", multipart(upload(filename=b""), field()))
    add("a field named email and no file", multipart(field(b"email", EML)))
    add("a field and a file with the same name", multipart(field(b"email", b"x"), upload()))
    add("two text fields with the same name", multipart(field(b"text", b"first"), field(b"text", b"second")))
    add("two email files", multipart(upload(filename=b"a.eml", data=b"A"), upload(filename=b"b.eml", data=b"B")))
    aba = multipart(field(b"a", b"1"), field(b"b", b"2"), field(b"a", b"3"))
    add("names a, b, a: grouped by first appearance", aba)
    add("an empty field value", multipart(field(value=b"")))
    add("an empty file", multipart(upload(data=b"")))
    add("a field value with CRLF, CR and LF inside", multipart(field(value=b"one\r\ntwo\rthree\nfour")))
    add("file data ending in CRLF", multipart(upload(data=EML + CRLF)))
    add("file data with every byte value", multipart(upload(data=bytes(range(256)))))
    add("a field value in UTF-8", multipart(field(value="Grüße, € and ☃".encode())))
    add("a field value with a NUL byte", multipart(field(value=b"a\x00b")))
    add("a field value that is only a line break", multipart(field(value=CRLF)))
    mixed = (upload(b"a", b"a1.eml", b"A1"), field(b"x", b"x1"), upload(b"b", b"b1.eml", b"B1"), field(b"y", b"y1"))
    mixed += (upload(b"a", b"a2.eml", b"A2"), field(b"x", b"x2"))
    add("files and fields with interleaved names", multipart(*mixed))
    first_empty = multipart(upload(filename=b"", data=b"A"), upload(filename=b"m.eml"), field())
    add("two email files, the first with an empty filename", first_empty)
    email = disposition(b"email", b"m.eml")
    add("a file with an empty Content-Type header", raw(email, b"Content-Type:", data=EML))

    # The decoder's states: preamble, boundaries, part ends, epilogue.
    add("no parts: only the closing boundary", b"--frontier--\r\n")
    add("no parts: the closing boundary without a line break", b"--frontier--")
    add("an empty body", b"")
    add("an empty body, chunked", b"", content_length=False)
    add("a body without any boundary", b"hello world\r\n")
    add("no closing boundary", multipart(field(), closing=b""))
    add("the body ends after the opening boundary", b"--frontier\r\n")
    add("the body is the opening boundary without a line break", b"--frontier")
    add("the body ends after the part headers", b"--frontier\r\n" + disposition() + CRLF)
    add("the body ends inside the blank line", b"--frontier\r\n" + disposition() + b"\r\n\r")
    add("the body ends right after the blank line", b"--frontier\r\n" + disposition() + b"\r\n\r\n")
    add("the body ends inside the data", b"--frontier\r\n" + disposition() + b"\r\n\r\nhel")
    add("the closing boundary is cut after one dash", multipart(field(), closing=b"--frontier-"))
    add("the closing boundary with spaces and a tab", multipart(field(), closing=b"--frontier-- \t\r\n"))
    add("the closing boundary with spaces and no line break", multipart(field(), closing=b"--frontier--  "))
    add("the closing boundary followed by text on its line", multipart(field(), closing=b"--frontier--garbage\r\n"))
    after_opening = multipart(field())[len(b"--frontier\r\n") :]  # the part headers, data and closing line
    add("the opening boundary with spaces and a tab", b"--frontier \t\r\n" + after_opening)
    add("the opening boundary followed by text", b"--frontierX\r\n" + after_opening)
    add("a boundary line inside data followed by text", multipart(field(value=b"a\r\n--frontierX b")))
    add("the boundary inside data without a line break before it", multipart(field(value=b"abc--frontier\r\ndef")))
    inner = b'\n--frontier\r\nContent-Disposition: form-data; name="x"\r\n\r\ny'
    add("a bare LF and the boundary inside data start a new part", multipart(field(value=b"abc" + inner)))
    add("a bare CR and the boundary inside data start a new part", multipart(field(value=b"abc\r" + inner[1:])))
    add("a longer boundary-like string inside data", multipart(field(value=b"a\r\n--frontierfrontier\r\nb")))
    add("a boundary prefix inside data", multipart(field(value=b"a\r\n--front\r\nb")))
    add("the body ends with a boundary prefix", b"--frontier\r\n" + disposition() + b"\r\n\r\nhello\r\n--front")
    late = multipart(field(b"late", b"late"))
    add("parts after the closing boundary are ignored", multipart(field(), epilogue=late))
    add("text after the closing boundary", multipart(field(), epilogue=b"This is the epilogue.\r\n"))
    add("text before the first boundary", multipart(field(), preamble=b"This is the preamble.\r\n"))
    add("a preamble without a line break before the boundary", multipart(field(), preamble=b"junk"))
    add("a preamble ending in a bare CR", multipart(field(), preamble=b"junk\r"))
    add("a preamble ending in a bare LF", multipart(field(), preamble=b"junk\n"))
    add("a CRLF before the first boundary", multipart(field(), preamble=CRLF))
    add("the boundary string in the middle of a preamble line", multipart(field(), preamble=b"see --frontier here\r\n"))
    add("a preamble and only the closing boundary", b"preamble\r\n--frontier--\r\n")
    add("the first boundary is the closing one and parts follow", b"--frontier--\r\n" + multipart(field()))
    add("one blank line before the part headers", b"--frontier\r\n\r\n" + after_opening)
    add("two blank lines before the part headers", b"--frontier\r\n\r\n\r\n" + after_opening)
    add("a part with no header lines", b"--frontier\r\n\r\nhello\r\n--frontier--\r\n")
    # A boundary right after the blank line: the line break that starts the data is also the one before the
    # boundary, so the data slice is inverted (end < start) and Python gives an empty value.
    cd = disposition()
    add("the closing boundary right after the blank line", b"--frontier\r\n" + cd + b"\r\n\r\n--frontier--\r\n")
    add("the closing boundary right after the blank line, LF", b"--frontier\n" + cd + b"\n\n--frontier--\n")
    add("the closing boundary right after the blank line, CR", b"--frontier\r" + cd + b"\r\r--frontier--\r")
    next_part = b'--frontier\r\nContent-Disposition: form-data; name="b"\r\n\r\nx\r\n--frontier--\r\n'
    add("the next boundary right after the blank line", b"--frontier\r\n" + cd + b"\r\n\r\n" + next_part)
    # Whitespace after a boundary is [^\S\n\r]: space, tab, VT and FF in a bytes pattern; nothing else.
    first_part = b"--frontier\r\n" + cd + b"\r\n\r\nhello\r\n--frontier"  # up to where the second boundary ends
    second_part = next_part[len(b"--frontier\r\n") :]  # the second part's headers, data and the closing line
    for label, byte in (("VT", b"\x0b"), ("FF", b"\x0c")):
        add(f"{label} after the opening boundary", b"--frontier" + byte + CRLF + after_opening)
        add(f"{label} after a boundary between two parts", first_part + byte + CRLF + second_part)
        add(f"{label} after the closing boundary", multipart(field(), closing=b"--frontier--" + byte + CRLF))
    add("VT and FF after the closing boundary, no line break", multipart(field(), closing=b"--frontier--\x0b\x0c"))
    for label, byte in (("NUL", b"\x00"), ("0x1C", b"\x1c"), ("0x85", b"\x85"), ("NBSP", b"\xc2\xa0")):
        add(f"{label} after the opening boundary is not whitespace", b"--frontier" + byte + CRLF + after_opening)
    add("the first boundary is the closing one, with a space and LF", b"--frontier-- \n")
    add("the first boundary is the closing one, with LF", b"--frontier--\n")
    add("the first boundary is the closing one, with CR", b"--frontier--\r")
    add("the first boundary is the closing one, with VT, and parts follow", b"--frontier--\x0b\r\n" + late)
    add("a preamble, then the closing boundary with whitespace", b"preamble\r\n--frontier-- \t\x0c\r\n")
    add("a preamble, then the closing boundary with LF", b"preamble\n--frontier--\n")
    add("a preamble, then the closing boundary with nothing after it", b"preamble\r\n--frontier--")
    add("a preamble, then the closing boundary with FF, and parts follow", b"pre\r\n--frontier--\x0c\r\n" + late)

    # Content-Disposition: present, its name and parameters (http.py parse_options_header).
    add("a part without Content-Disposition", raw(b"Content-Type: text/plain"))
    add("the second part has no Content-Disposition", multipart(field(), ([b"X-Other: 1"], b"x")))
    add("Content-Disposition without a name", raw(b"Content-Disposition: form-data"))
    add("a file without a name", multipart(upload(name=None)))
    add("an empty name", multipart(field(b"")))
    add("a lower-case Content-Disposition header name", raw(b'content-disposition: form-data; name="text"'))
    add("an upper-case Content-Disposition header name", raw(b'CONTENT-DISPOSITION: form-data; name="text"'))
    add("an empty Content-Disposition value", raw(b"Content-Disposition:"))
    add("a Content-Disposition line without a colon", raw(b"Content-Disposition"))
    add("spaces and a tab before the header colon", raw(b'Content-Disposition \t: form-data; name="text"'))
    add("no space after the header colon", raw(b'Content-Disposition:form-data; name="text"'))
    add("the disposition type is attachment", raw(b'Content-Disposition: attachment; name="text"'))
    add("the disposition type is missing", raw(b'Content-Disposition: ; name="text"'))
    add("parameters without a disposition type", raw(b'Content-Disposition: name="text"'))
    add("two Content-Disposition headers: the first counts", raw(disposition(b"first"), disposition(b"second")))
    add("an unquoted name", raw(b"Content-Disposition: form-data; name=text"))
    add("an upper-case NAME parameter", raw(b'Content-Disposition: form-data; NAME="text"'))
    add("spaces around the equals sign", raw(b'Content-Disposition: form-data; name = "text"'))
    add("no space after the semicolon", raw(b'Content-Disposition: form-data;name="text"'))
    add("spaces and a tab after the semicolon", raw(b'Content-Disposition: form-data;  \t name="text"'))
    # Between two parameters the delimiter is ";" and any spaces and tabs after it (http.py _parameter_delimiter_re).
    add("a tab after the semicolon between two parameters", raw(b'Content-Disposition: form-data; name="text";\tfilename="m"'))
    add("a name given twice: the later counts", raw(b'Content-Disposition: form-data; name="first"; name="second"'))
    add("a quoted name with %22", multipart(field(b"a%22b")))
    add("a quoted name with a backslash-escaped quote", multipart(field(b'a\\"b')))
    add("a filename with backslash-escaped quotes", multipart(upload(filename=b'say \\"hi\\".eml')))
    add("a Windows path as filename: backslashes are escapes", multipart(upload(filename=b"C:\\fakepath\\m.eml")))
    add("a filename with a doubled backslash", multipart(upload(filename=b"a\\\\b.eml")))
    add("a filename ending in a backslash", multipart(upload(filename=b"m.eml\\")))
    add("an unterminated quoted name", raw(b'Content-Disposition: form-data; name="text'))
    add("an unterminated quoted filename", rfc2231(b'filename="m.eml'))
    add("a semicolon inside a quoted filename", multipart(upload(filename=b"a;b.eml")))
    add("an equals sign and spaces inside a quoted filename", multipart(upload(filename=b"a = b.eml")))
    add("percent escapes in a quoted filename stay, except %22", multipart(upload(filename=b"100%25 %22sure%22.eml")))
    add("raw UTF-8 bytes in a filename", multipart(upload(filename="Grüße €.eml".encode())))
    add("a raw Latin-1 byte in a filename", multipart(upload(filename=b"caf\xe9.eml")))
    add("a raw invalid UTF-8 byte in another header", multipart(field(b"text", b"hello", b"X-Note: \xff")))
    add("a NUL byte in a quoted name", multipart(field(b"a\x00b")))
    add("raw UTF-8 bytes in a name", multipart(field("tëxt".encode())))
    add("a name ending in an escaped backslash", multipart(field(b"a\\\\")))
    email_headers = upload()[0]
    short_length = multipart((email_headers + [b"Content-Length: 3"], EML))
    add("a part Content-Length shorter than its data is ignored", short_length)
    add("a part Content-Length that is no number is ignored", multipart((email_headers + [b"Content-Length: x"], EML)))
    add("filename*= in UTF-8", rfc2231(b"filename*=UTF-8''%E2%82%AC%20rates.eml"))
    add("filename*= in ISO-8859-1", rfc2231(b"filename*=iso-8859-1''caf%E9.eml"))
    add("filename*= in US-ASCII with a high byte", rfc2231(b"filename*=us-ascii''caf%E9.eml"))
    add("filename*= in ascii", rfc2231(b"filename*=ascii''plain.eml"))
    add("filename*= in an unknown charset stays percent-encoded", rfc2231(b"filename*=koi8-r''%F0%D2.eml"))
    add("filename*= with an empty charset", rfc2231(b"filename*=''a%20b.eml"))
    add("filename*= with a language tag", rfc2231(b"filename*=utf-8'en'a%20b.eml"))
    add("filename*= without the charset quotes", rfc2231(b"filename*=plain.eml"))
    add("filename*= with invalid UTF-8 escapes", rfc2231(b"filename*=utf-8''%FF%FE.eml"))
    add("filename*= with a quoted value", rfc2231(b"filename*=\"utf-8''a%20b.eml\""))
    add("filename then filename*: the later counts", rfc2231(b"filename=\"plain.eml\"; filename*=utf-8''%E2%82%AC.eml"))
    add("filename* then filename: the later counts", rfc2231(b"filename*=utf-8''%E2%82%AC.eml; filename=\"plain.eml\""))
    add("a filename in two continuation pieces", rfc2231(b'filename*0="part"; filename*1="ial.eml"'))
    add("continuation pieces with a charset", rfc2231(b"filename*0*=utf-8''%E2%82%AC; filename*1*=%20x.eml"))
    add("continuation pieces that split a UTF-8 sequence", rfc2231(b"filename*0*=utf-8''%E2%82; filename*1*=%AC.eml"))
    add("continuation pieces out of order are joined in order seen", rfc2231(b'filename*1="b.eml"; filename*0="a"'))
    add("a plain filename after continuation pieces wins", rfc2231(b'filename*0="a"; filename*1="b"; filename="c.eml"'))
    add("continuation pieces after a plain filename win", rfc2231(b'filename="c.eml"; filename*0="a"; filename*1="b"'))
    add("name*= in UTF-8", raw(b"Content-Disposition: form-data; name*=utf-8''t%C3%A9xt"))
    add("name*= in ISO-8859-1", raw(b"Content-Disposition: form-data; name*=iso-8859-1''t%E9xt"))
    # urllib.parse.unquote keeps "+" and bad escapes as they are, and decodes with errors="replace".
    add("filename*= with a plus sign", rfc2231(b"filename*=utf-8''a+b.eml"))
    add("filename*= in ISO-8859-1 with a plus sign", rfc2231(b"filename*=iso-8859-1''a+b%e9.eml"))
    add("filename*= with a lone percent sign", rfc2231(b"filename*=utf-8''100%.eml"))
    add("filename*= ending in a percent sign", rfc2231(b"filename*=utf-8''a.eml%"))
    add("filename*= ending in half an escape", rfc2231(b"filename*=utf-8''a.eml%E"))
    add("filename*= with %zz", rfc2231(b"filename*=utf-8''a%zzb.eml"))
    add("filename*= with an escape of one hex digit", rfc2231(b"filename*=utf-8''a%2zb.eml"))
    add("filename*= with lower-case hex", rfc2231(b"filename*=utf-8''%e2%82%ac.eml"))
    for label, escapes in (
        ("a cut 3-byte sequence before a letter", b"%E2%82x"),
        ("a cut 4-byte sequence before a letter", b"%F0%9F%98x"),
        ("a surrogate", b"%ED%A0%80"),
        ("an overlong 3-byte sequence", b"%E0%80%80"),
        ("an overlong 2-byte sequence", b"%C0%AF"),
        ("a code point above U+10FFFF", b"%F4%90%80%80"),
        ("a lone continuation byte", b"%80"),
    ):
        add(f"filename*= with {label}", rfc2231(b"filename*=utf-8''a" + escapes + b"b.eml"))
    add("filename*= ending in a cut 4-byte sequence", rfc2231(b"filename*=utf-8''a.eml%F0%9F%98"))
    # The token regex is ASCII only, so an unquoted value stops at the first non-ASCII character.
    add("an unquoted non-ASCII name", raw("Content-Disposition: form-data; name=tëxt".encode()))
    unquoted = 'Content-Disposition: form-data; name="email"; filename=café.eml'.encode()
    add("an unquoted non-ASCII filename", raw(unquoted))
    add("a space between the equals sign and a quoted name", raw(b'Content-Disposition: form-data; name= "text"'))
    # A backslash escapes any character but LF (re "." without DOTALL), including NEL, U+2028 and U+2029.
    add("a backslash before NEL in a quoted name", multipart(field(b"a\\\xc2\x85b")))
    add("a backslash before U+2028 in a quoted name", multipart(field(b"a\\\xe2\x80\xa8b")))
    add("a backslash before U+2029 in a quoted filename", multipart(upload(filename=b"a\\\xe2\x80\xa9b.eml")))
    add("a backslash before a non-ASCII letter in a quoted filename", multipart(upload(filename=b"caf\\\xc3\xa9.eml")))
    add("a backslash before a tab in a quoted name", multipart(field(b"a\\\tb")))

    # Part header lines (sansio/multipart.py _parse_headers).
    add("a header continued with a space", raw(b'Content-Disposition: form-data;\r\n name="text"'))
    add("a header continued with a tab", raw(b'Content-Disposition: form-data;\r\n\tname="text"'))
    add("a header continued after a bare LF", raw(b'Content-Disposition: form-data;\n name="text"'))
    add("a header continued after a bare CR", raw(b'Content-Disposition: form-data;\r name="text"'))
    add("a header continued over three lines", raw(b'Content-Disposition:\r\n form-data;\r\n\t name="text"'))
    add("a continuation inside a quoted name", raw(b'Content-Disposition: form-data; name="te\r\n xt"'))
    add("a space before the first header line", raw(b' Content-Disposition: form-data; name="text"'))
    add("spaces and tabs around a header line", raw(b'  Content-Disposition: form-data; name="text" \t'))
    add("a header line without a colon", raw(disposition(), b"garbage line"))
    add("a header value with colons", raw(disposition(), b"X-Note: a:b:c"))
    add("an empty header name", raw(b": value", disposition()))
    add("a part header of 400,000 bytes", raw(disposition(), b"X-Pad: " + b"p" * 400_000))
    # A continuation is one line break and one space or tab, replaced by one space.
    add("a header continued after a bare LF and a tab", raw(b'Content-Disposition: form-data;\n\tname="text"'))
    add("a header continued after a bare CR and a tab", raw(b'Content-Disposition: form-data;\r\tname="text"'))
    add("LF CR space is not one continuation", raw(b'Content-Disposition: form-data;\n\r name="text"'))
    add("two spaces after a line break in a quoted name", raw(b'Content-Disposition: form-data; name="te\r\n  xt"'))
    add("a space, a tab and a space after the line break", raw(b'Content-Disposition: form-data;\r\n \t name="text"'))
    # Lines split only at CR, LF and CRLF (bytes.splitlines), and strip only removes spaces and tabs.
    edges = (("VT", b"\x0b"), ("FF", b"\x0c"), ("NUL", b"\x00"), ("NBSP", b"\xc2\xa0"), ("U+3000", b"\xe3\x80\x80"))
    for label, chars in edges:
        add(f"{label} before the header name", raw(chars + cd))
        add(f"{label} before the header colon", raw(b"Content-Disposition" + chars + b': form-data; name="text"'))
        add(f"{label} at the end of the header line", raw(cd + chars))
        typed = b"Content-Type: message/rfc822" + chars
        add(f"{label} at the end of a file's Content-Type", raw(email, typed, data=EML))
    add("FF at the start of a file's Content-Type value", raw(email, b"Content-Type: \x0cmessage/rfc822", data=EML))
    splitters = (
        ("VT", b"\x0b"),
        ("FF", b"\x0c"),
        ("0x1C", b"\x1c"),
        ("0x1D", b"\x1d"),
        ("0x1E", b"\x1e"),
        ("NEL", b"\xc2\x85"),
        ("U+2028", b"\xe2\x80\xa8"),
        ("U+2029", b"\xe2\x80\xa9"),
    )
    for label, chars in splitters:
        add(f"{label} inside a header line does not split it", raw(b"X-Note: a" + chars + cd))
    # Header names match with Python's str.lower(), which folds none of these into "content-disposition".
    # Each letter stands where Java's equalsIgnoreCase would fold it: the long s for "s", the dotless and dotted I
    # for the first "i".
    add("a header name with U+017F (long s)", raw('Content-Di\u017fposition: form-data; name="text"'.encode()))
    add("a header name with U+0131 (dotless i)", raw('Content-D\u0131sposition: form-data; name="text"'.encode()))
    add("a header name with U+0130 (dotted I)", raw('Content-D\u0130sposition: form-data; name="text"'.encode()))
    add("a valid UTF-8 non-ASCII header name", multipart(field(b"text", b"hello", "X-Noté: 1".encode())))
    add("a non-ASCII name in place of Content-Disposition", raw('Cöntent-Disposition: form-data; name="text"'.encode()))
    # Header lines decode as strict UTF-8; the error text is Python's, with positions in the stripped line.
    for label, line in (
        ("a cut 3-byte sequence inside a header line", b"X-Note: \xe2\x82x"),
        ("a cut 4-byte sequence inside a header line", b"X-Note: \xf0\x9f\x98x"),
        ("a 2-byte lead byte at the end of a header line", b"X-Note: ab\xc3"),
        ("a cut 3-byte sequence at the end of a header line", b"X-Note: ab\xe2\x82"),
        ("a cut 4-byte sequence at the end of a header line", b"X-Note: ab\xf0\x9f\x98"),
        ("a surrogate in a header line", b"X-Note: \xed\xa0\x80"),
        ("an overlong 3-byte sequence in a header line", b"X-Note: \xe0\x80\x80"),
        ("an overlong 2-byte sequence in a header line", b"X-Note: \xc0\xaf"),
        ("a code point above U+10FFFF in a header line", b"X-Note: \xf4\x90\x80\x80"),
        ("a lone continuation byte in a header line", b"X-Note: \x80"),
        ("byte F5 in a header line", b"X-Note: \xf5\x80\x80\x80"),
    ):
        add(label, multipart(field(b"text", b"hello", line)))
    add("an invalid byte after a merged continuation", raw(b'Content-Disposition: form-data;\r\n   name="caf\xe9"'))
    add("an invalid byte after stripped leading spaces", raw(b'   Content-Disposition: form-data; name="caf\xe9"'))
    add("an invalid byte after a stripped leading tab", raw(b'\t Content-Disposition: form-data;\n\tname="caf\xe9"'))

    # Line breaks: CRLF, LF and CR are all accepted, and so are mixes of them.
    add("LF line breaks everywhere", multipart(field(), upload(data=b"Subject: hi\n\nbody\n"), nl=b"\n"))
    add("LF line breaks everywhere, chunked", multipart(field(), upload(), nl=b"\n"), content_length=False)
    add("CR line breaks everywhere", multipart(field(), upload(data=b"Subject: hi\r\rbody\r"), nl=b"\r"))
    add("CRLF headers and LF boundaries", b"--frontier\n" + disposition() + b"\r\n\r\nhello\n--frontier--\n")
    add("LF then CRLF is not a blank line", b"--frontier\r\n" + disposition() + b"\n\r\nhello\r\n--frontier--\r\n")
    add("CRLF then LF ends the headers", b"--frontier\r\n" + disposition() + b"\r\n\nhello\r\n--frontier--\r\n")
    add("CR CR LF ends the headers", b"--frontier\r\n" + disposition() + b"\r\r\nhello\r\n--frontier--\r\n")
    add("CRLF CR is not a blank line", b"--frontier\r\n" + disposition() + b"\r\n\rhello\r\n--frontier--\r\n")
    add("a bare CR before the closing boundary", b"--frontier\r\n" + disposition() + b"\r\n\r\nhello\r--frontier--\r\n")
    add("a bare LF before the closing boundary", b"--frontier\r\n" + disposition() + b"\r\n\r\nhello\n--frontier--\r\n")
    add("LF CR after the opening boundary", b"--frontier\n\r" + disposition() + b"\r\n\r\nhello\r\n--frontier--\r\n")
    add("CR line breaks with a CRLF blank line", b"--frontier\r" + disposition() + b"\r\n\r\nhello\r--frontier--\r")

    # A field's charset (formparser.py get_part_charset); file data is never decoded.
    def charset(content_type: bytes, value: bytes) -> bytes:
        return multipart(field(b"text", value, b"Content-Type: " + content_type))

    add("a field in iso-8859-1", charset(b"text/plain; charset=iso-8859-1", b"caf\xe9"))
    add("a field in ISO-8859-1 (upper case)", charset(b"text/plain; charset=ISO-8859-1", b"caf\xe9"))
    add("a field with a quoted charset", charset(b'text/plain; charset="iso-8859-1"', b"caf\xe9"))
    add("a field in us-ascii with a high byte", charset(b"text/plain; charset=us-ascii", b"caf\xe9"))
    add("a field in ascii with a high byte", charset(b"text/plain; charset=ascii", b"caf\xe9"))
    add("a field in utf-8", charset(b"text/plain; charset=utf-8", "café".encode()))
    add("charset windows-1252 falls back to UTF-8", charset(b"text/plain; charset=windows-1252", b"caf\xe9"))
    add("charset utf-16 falls back to UTF-8", charset(b"text/plain; charset=utf-16", "hi".encode("utf-16")))
    add("charset latin1 is not in the list", charset(b"text/plain; charset=latin1", b"caf\xe9"))
    add("a field Content-Type without a charset", charset(b"text/plain", "café".encode()))
    add("an empty field Content-Type", charset(b"", b"caf\xe9"))
    add("a charset without a media type", charset(b"; charset=iso-8859-1", b"caf\xe9"))
    two = (b"Content-Type: text/plain; charset=iso-8859-1", b"Content-Type: text/plain; charset=utf-8")
    add("two field Content-Types: the first counts", multipart(field(b"text", b"caf\xe9", *two)))
    broken = b"a\xffb\xe2\x82c\xed\xa0\x80d\xf0\x9f\x98e\xc0\xafz"  # bad start, cut, surrogate, cut, overlong
    add("invalid UTF-8 in a field becomes U+FFFD", multipart(field(value=broken)))
    # One U+FFFD for each maximal invalid subpart, as CPython's "replace" gives.
    for label, value in (
        ("a cut 3-byte sequence before a letter", b"a\xe2\x82b"),
        ("a cut 4-byte sequence before a letter", b"a\xf0\x9f\x98b"),
        ("a surrogate", b"a\xed\xa0\x80b"),
        ("an overlong 3-byte sequence", b"a\xe0\x80\x80b"),
        ("an overlong 2-byte sequence", b"a\xc0\xafb"),
        ("a code point above U+10FFFF", b"a\xf4\x90\x80\x80b"),
        ("byte F5", b"a\xf5\x80b"),
        ("two lone continuation bytes", b"a\x80\xbfb"),
        ("a cut 2-byte sequence at the end", b"caf\xc3"),
        ("a cut 3-byte sequence at the end", b"x\xe2\x82"),
        ("a cut 4-byte sequence at the end", b"x\xf0\x9f\x98"),
    ):
        add(f"a field value with {label}", multipart(field(value=value)))
    add("charset*= on a field's Content-Type", charset(b"text/plain; charset*=utf-8''iso-8859-1", b"caf\xe9"))
    pieces_ct = b"text/plain; charset*0=iso-8859; charset*1=-1"
    add("a charset in continuation pieces on a field", charset(pieces_ct, b"caf\xe9"))
    latin = b"text/plain; charset=iso-8859-1"
    add("a charset on a file does not decode it", multipart(upload(data=b"caf\xe9", content_type=latin)))
    add("a file content type with parameters is kept whole", multipart(upload(content_type=b'message/rfc822; x="1"')))
    add("an upper-case CONTENT-TYPE header on a file", raw(email, b"CONTENT-TYPE: message/rfc822", data=EML))
    add("two Content-Types on a file: the first counts", raw(email, *two, data=EML))

    # The request's Content-Type: the mimetype and the boundary (sansio/request.py, formparser.py).
    def bounded(boundary: bytes) -> bytes:
        return multipart(field(), boundary=boundary)

    add("a quoted boundary", multipart(field()), 'multipart/form-data; boundary="frontier"')
    add("a quoted boundary with spaces", bounded(b"a b c"), 'multipart/form-data; boundary="a b c"')
    add("a boundary with regex characters", bounded(b"a.b*c+(d)?"), 'multipart/form-data; boundary="a.b*c+(d)?"')
    webkit = b"----WebKitFormBoundary7MA4YWxkTrZu0gW"
    webkit_ct = "multipart/form-data; boundary=" + webkit.decode()
    add("a boundary as browsers send it", multipart(field(), upload(), boundary=webkit), webkit_ct)
    add("a boundary of 70 characters", bounded(b"b" * 70), "multipart/form-data; boundary=" + "b" * 70)
    add("a boundary of one character", bounded(b"x"), "multipart/form-data; boundary=x")
    add("no boundary parameter", multipart(field()), "multipart/form-data")
    add("only a semicolon after the mimetype", multipart(field()), "multipart/form-data;")
    add("an empty quoted boundary", multipart(field()), 'multipart/form-data; boundary=""')
    add("a boundary parameter without a value", multipart(field()), "multipart/form-data; boundary=")
    add("a non-ASCII boundary", bounded(b"fr\xe9ontier"), 'multipart/form-data; boundary="fr\u00e9ontier"')
    add("a boundary with %22", bounded(b'a"b'), 'multipart/form-data; boundary="a%22b"')
    add("a boundary with a backslash-escaped quote", bounded(b'a"b'), 'multipart/form-data; boundary="a\\"b"')
    add("an upper-case mimetype and parameter name", multipart(field()), "MULTIPART/FORM-DATA; BOUNDARY=frontier")
    add("a mixed-case mimetype", multipart(field()), "Multipart/Form-Data; boundary=frontier")
    add("no space after the semicolon in Content-Type", multipart(field()), "multipart/form-data;boundary=frontier")
    add("spaces and tabs around the mimetype", multipart(field()), " \tmultipart/form-data \t; boundary=frontier")
    plain = multipart(field())
    add("a boundary given twice: the later counts", plain, "multipart/form-data; boundary=wrong; boundary=frontier")
    add("a charset parameter before the boundary", plain, "multipart/form-data; charset=utf-8; boundary=frontier")
    add("an RFC 2231 boundary", multipart(field()), "multipart/form-data; boundary*=utf-8''frontier")
    add("a boundary in two continuation pieces", plain, "multipart/form-data; boundary*0=fron; boundary*1=tier")
    spaced = 'multipart/form-data; boundary="frontier "'
    add("a quoted boundary with a trailing space, body without it", plain, spaced)
    add("a quoted boundary with a trailing space, body with it", bounded(b"frontier "), spaced)
    add("an unquoted boundary stops at a slash", bounded(b"front"), "multipart/form-data; boundary=front/ier")
    add("the body's boundary differs in case", multipart(field()), "multipart/form-data; boundary=FRONTIER")
    add("multipart/mixed is not parsed as a form", multipart(field()), "multipart/mixed; boundary=frontier")
    add("text/plain is not parsed as a form", multipart(field()), "text/plain; boundary=frontier")
    add("a longer mimetype is not parsed as a form", multipart(field()), "multipart/form-data-x; boundary=frontier")
    two_e = 'multipart/form-data; boundary="fr\u00e9\u00e9ontier"'
    add("a boundary with two adjacent non-ASCII characters", bounded(b"fr\xe9\xe9ontier"), two_e)
    apart = 'multipart/form-data; boundary="fr\u00e9o\u00e9ntier"'
    add("a boundary with two non-ASCII characters apart", bounded(b"fr\xe9o\xe9ntier"), apart)
    add("an RFC 2231 boundary with a non-ASCII character", plain, "multipart/form-data; boundary*=utf-8''fr%C3%A9")
    # The boundary goes into a regex as an escaped literal (re.escape), whatever bytes it has.
    add("a quoted boundary with an escaped backslash", bounded(b"a\\b"), 'multipart/form-data; boundary="a\\\\b"')
    add("a quoted boundary with a backslash and E", bounded(b"a\\Eb"), 'multipart/form-data; boundary="a\\\\Eb"')
    q_e = 'multipart/form-data; boundary="\\\\Q.\\\\E"'
    add("a quoted boundary with backslash-Q and backslash-E", bounded(b"\\Q.\\E"), q_e)
    add("an RFC 2231 boundary of CR LF", bounded(CRLF), "multipart/form-data; boundary*=utf-8''%0D%0A")
    add("an RFC 2231 boundary with a NUL", bounded(b"a\x00b"), "multipart/form-data; boundary*=utf-8''a%00b")
    add("a boundary of one dash", bounded(b"-"), "multipart/form-data; boundary=-")
    add("a boundary of two dashes", bounded(b"--"), "multipart/form-data; boundary=--")
    add("a boundary of four dashes", bounded(b"----"), "multipart/form-data; boundary=----")
    add("a quoted boundary with a tab", bounded(b"a\tb"), 'multipart/form-data; boundary="a\tb"')
    tabbed = 'multipart/form-data; boundary="frontier\t"'
    add("a quoted boundary ending in a tab, body without it", plain, tabbed)
    add("a quoted boundary ending in a tab, body with it", bounded(b"frontier\t"), tabbed)
    add("a quoted boundary of one space", bounded(b" "), 'multipart/form-data; boundary=" "')

    # The part limit (sansio/multipart.py next_event).
    ten = [field(b"f%d" % i, b"v%d" % i) for i in range(10)]
    add("10 parts", multipart(*ten))
    add("11 parts", multipart(*ten, field(b"f10", b"v10")))
    add("11 parts, chunked", multipart(*ten, field(b"f10", b"v10")), content_length=False)
    add("an 11th part without Content-Disposition", multipart(*ten, ([b"X-Other: 1"], b"x")))
    add("10 parts and an 11th after the closing boundary", multipart(*ten, epilogue=late))
    add("10 parts and no closing boundary", multipart(*ten, closing=b""))

    # The field limit (formparser.py MultiPartParser.parse) and the buffer limit (sansio/multipart.py receive_data).
    add("a field of 500,000 bytes", multipart(field(value=b"a" * 500_000)))
    add("a field of 500,001 bytes", multipart(field(value=b"a" * 500_001)))
    add("a field of 500,001 bytes, chunked", multipart(field(value=b"a" * 500_001)), content_length=False)
    add("a field of 500,001 bytes without a name", multipart(field(None, b"a" * 500_001)))
    add("a short field, then a field of 500,001 bytes", multipart(field(), field(b"second", b"b" * 500_001)))
    add("two fields of 300,000 bytes", multipart(field(b"a", b"a" * 300_000), field(b"b", b"b" * 300_000)))
    latin_field = field(b"text", b"\xe9" * 500_001, b"Content-Type: " + latin)
    add("a field of 500,001 bytes in iso-8859-1", multipart(latin_field))
    add("a file of 500,001 bytes", multipart(upload(data=b"a" * 500_001)))
    add("a file of 700,000 bytes", multipart(upload(data=b"a" * 700_000)))
    add("a file of 700,000 bytes, chunked", multipart(upload(data=b"a" * 700_000)), content_length=False)
    # The decoder checks its buffer plus the whole new 64 KiB read, so where a read ends matters: a boundary in
    # the 7th read (up to 458,752 bytes) empties the buffer in time, one in the 8th read does not.
    big_file = upload(data=b"a" * 100_000)
    add("a preamble of 458,000 bytes and a big file", multipart(big_file, preamble=b"p" * 458_000 + CRLF))
    add("a preamble of 460,000 bytes and a big file", multipart(big_file, preamble=b"p" * 460_000 + CRLF))
    add("a preamble of 499,000 bytes and a short field", multipart(field(), preamble=b"p" * 499_000 + CRLF))
    add("a preamble of 500,000 bytes and a short field", multipart(field(), preamble=b"p" * 500_000 + CRLF))
    add("a preamble of 400,000 bytes and no boundary", b"p" * 400_000)
    add("a preamble of 600,000 bytes and no boundary", b"p" * 600_000)
    open_headers = b"--frontier\r\n" + disposition() + b"\r\nX-Pad: "
    add("part headers of 600,000 bytes that never end", open_headers + b"p" * 600_000)
    add("part headers of 400,000 bytes that never end", open_headers + b"p" * 400_000)
    add("an epilogue of 400,000 bytes", multipart(field(), epilogue=b"e" * 400_000))
    add("an epilogue of 600,000 bytes", multipart(field(), epilogue=b"e" * 600_000))
    # The buffer may hold exactly 500,000 bytes: the decoder checks buffer + read > 500,000.
    for total in (500_000, 500_001):
        add(f"a preamble that never ends, {total:,} bytes", b"p" * total)
        add(f"a preamble that never ends, {total:,} bytes, chunked", b"p" * total, content_length=False)

    # The body limit (wsgi.py get_input_stream and LimitedStream).
    for total in (1_048_575, 1_048_576, 1_048_577, 2_000_000):
        add(f"a body of {total:,} bytes", sized(total))
        add(f"a body of {total:,} bytes, chunked", sized(total), content_length=False)
    add("a preamble of 1,048,577 bytes and no boundary", b"p" * 1_048_577)
    add("a preamble of 1,048,577 bytes and no boundary, chunked", b"p" * 1_048_577, content_length=False)
    # Werkzeug keeps reading after the closing boundary, so an epilogue counts towards the body limit.
    for size, epilogue in ((1_040_000, 20_000), (700_000, 400_000)):
        body = multipart(upload(data=b"a" * size), epilogue=b"e" * epilogue)
        label = f"a file of {size:,} bytes and an epilogue of {epilogue:,} bytes"
        add(label, body)
        add(label + ", chunked", body, content_length=False)

    # The 64 KiB reads: line breaks and boundaries cut by a read's edge (sansio/multipart.py _parse_data and
    # _last_partial_boundary_index). A file fills the first read, so the delimiter after it starts k bytes before
    # the edge, for every k.
    edge_ct = "multipart/form-data; boundary=edge"
    second = b'Content-Disposition: form-data; name="text"\r\n\r\nhello\r\n--edge--\r\n'

    def at_edge(delimiter: bytes, k: int, rest: bytes, nl: bytes = CRLF, edge: int = BUFFER_SIZE) -> bytes:
        head = b"--edge" + nl + b'Content-Disposition: form-data; name="email"; filename="m.eml"' + nl + nl
        return head + b"a" * (edge - k - len(head)) + delimiter + rest

    for label, delimiter, rest in (
        ("the next boundary", b"\r\n--edge\r\n", second),
        ("the closing boundary", b"\r\n--edge--\r\n", b""),
        ("a boundary with trailing whitespace", b"\r\n--edge \t\r\n", second),
    ):
        for k in range(len(delimiter) + 1):
            add(f"read edge: {label}, {k} of its bytes before the edge", at_edge(delimiter, k, rest), edge_ct)
    lf_second = second.replace(CRLF, b"\n")
    for k in range(len(b"\n--edge\n") + 1):
        body = at_edge(b"\n--edge\n", k, lf_second, b"\n")
        add(f"read edge: an LF boundary, {k} of its bytes before the edge", body, edge_ct)
    blank = b"\r\n--edge\r\n" + b'Content-Disposition: form-data; name="text"'
    for k in range(5):
        body = at_edge(blank, k + len(blank), b"\r\n\r\nhello\r\n--edge--\r\n")
        add(f"read edge: the blank line after part headers, {k} of its bytes before the edge", body, edge_ct)
    body = at_edge(b"\r\n--ed", 6, b"gy more\r\n--edge--\r\n")
    add("read edge: a boundary prefix that is not a boundary", body, edge_ct)
    body = at_edge(b"\r\n--edge--\r\n", 3, b"", edge=2 * BUFFER_SIZE)
    add("read edge: the closing boundary at the second edge", body, edge_ct)
    add("read edge: the closing boundary at the second edge, chunked", body, edge_ct, False)
    # The search goes back len(boundary) + 8 bytes from the buffer's end (SEARCH_EXTRA_LENGTH): "--", the boundary and
    # up to 6 spaces before the edge are found after the next read; with 7, Werkzeug misses the first boundary.
    for spaces, before in ((2, 1), (6, 6), (7, 7), (20, 15)):
        line = b"\r\n--edge" + b" " * spaces + CRLF
        body = b"p" * (BUFFER_SIZE - len(b"\r\n--edge") - before) + line + second
        add(f"read edge: the first boundary with {spaces} trailing spaces, {before} before the edge", body, edge_ct)
    # The first boundary after a preamble that fills the first read; with 9 bytes before the edge, its CR and LF
    # are in different reads.
    first = b"\r\n--edge\r\n"
    for k in range(len(first) + 1):
        body = b"p" * (BUFFER_SIZE - k) + first + second
        add(f"read edge: the first boundary, {k} of its bytes before the edge", body, edge_ct)
    # A CR CR LF header end: when the read ends after CR CR, the blank line is CR CR and the LF is the value's
    # first byte.
    for k in range(4):
        body = at_edge(blank, k + len(blank), b"\r\r\nhello\r\n--edge--\r\n")
        add(f"read edge: a CR CR LF header end, {k} of its bytes before the edge", body, edge_ct)
    return cases


# Random mutations of valid bodies.

_PALETTE = b"\r\n-\"; =:\t\\%*'aZ0\x00\x80\xe9\xff"
_HEADER_EDITS = (
    (b"Content-Disposition", b"content-disposition"),
    (b"Content-Disposition", b"CONTENT-DISPOSITION"),
    (b"Content-Disposition", b"X-Disposition"),
    (b"Content-Disposition: ", b"Content-Disposition:"),
    (b"Content-Disposition: ", b"Content-Disposition :"),
    (b"form-data; ", b"form-data;"),
    (b"form-data; ", b""),
    (b"form-data", b"attachment"),
    (b'name="', b"name="),
    (b'name="', b'name = "'),
    (b'name="', b'NAME="'),
    (b'; name="', b';\r\n\tname="'),
    (b'; name="', b';\n name="'),
    (b'filename="', b"filename*=utf-8''"),
    (b'filename="', b'filename="\xe9'),
    (b'filename="', b'filename="C:\\\\'),
    (b'"', b""),
    (b'"', b"%22"),
    (b'"', b'\\"'),
    (b"Content-Type: ", b"Content-Type: text/plain; charset=iso-8859-1\r\nX-Was: "),
    (b"\r\n\r\n", b"\r\n \r\n"),
    (b"\r\n\r\n", b"\r\nX-Extra: 1\r\n\r\n"),
)


def _start(body: bytes, focus: int) -> int:
    """Mutations land at or after `focus` (near the read edge for the large template), if the body is long enough."""
    return focus if focus < len(body) else 0


def _position(rng: random.Random, body: bytes, focus: int) -> int:
    return rng.randrange(_start(body, focus), len(body))


def _breaks(body: bytes, focus: int) -> list[int]:
    return [i for i in range(_start(body, focus), len(body)) if body[i] in b"\r\n"]


def _flip(rng, ct, body, boundary, focus):
    if not body:
        return ct, CRLF, "CRLF into the empty body"
    pos = _position(rng, body, focus)
    new = rng.randrange(256) if rng.randrange(4) == 0 else _PALETTE[rng.randrange(len(_PALETTE))]
    return ct, body[:pos] + bytes([new]) + body[pos + 1 :], f"byte {pos} = 0x{new:02x}"


def _delete_break(rng, ct, body, boundary, focus):
    breaks = _breaks(body, focus)
    if not breaks:
        return _flip(rng, ct, body, boundary, focus)
    pos = breaks[rng.randrange(len(breaks))]
    return ct, body[:pos] + body[pos + 1 :], f"delete the line break byte at {pos}"


def _duplicate_break(rng, ct, body, boundary, focus):
    breaks = _breaks(body, focus)
    if not breaks:
        return _flip(rng, ct, body, boundary, focus)
    pos = breaks[rng.randrange(len(breaks))]
    return ct, body[:pos] + body[pos : pos + 1] + body[pos:], f"double the line break byte at {pos}"


def _swap_break(rng, ct, body, boundary, focus):
    breaks = _breaks(body, focus)
    if not breaks:
        return _flip(rng, ct, body, boundary, focus)
    pos = breaks[rng.randrange(len(breaks))]
    if body[pos : pos + 2] == CRLF and rng.randrange(2) == 0:
        return ct, body[:pos] + b"\n\r" + body[pos + 2 :], f"CRLF at {pos} to LF CR"
    new, label = (b"\n", "LF") if body[pos] == 13 else (b"\r", "CR")
    return ct, body[:pos] + new + body[pos + 1 :], f"line break byte at {pos} to {label}"


def _truncate(rng, ct, body, boundary, focus):
    if not body:
        return _flip(rng, ct, body, boundary, focus)
    pos = _position(rng, body, focus)
    return ct, body[:pos], f"truncate to {pos} bytes"


def _edit_header(rng, ct, body, boundary, focus):
    start = _start(body, focus)
    edits = [(old, new) for old, new in _HEADER_EDITS if body.find(old, start) != -1]
    if not edits:
        return _flip(rng, ct, body, boundary, focus)
    old, new = edits[rng.randrange(len(edits))]
    found, pos = [], body.find(old, start)
    while pos != -1:
        found.append(pos)
        pos = body.find(old, pos + 1)
    pos = found[rng.randrange(len(found))]
    return ct, body[:pos] + new + body[pos + len(old) :], f"edit {old!r} to {new!r} at {pos}"


def _insert_boundary(rng, ct, body, boundary, focus):
    noises = (
        b"\r\n--" + boundary[: rng.randrange(len(boundary) + 1)],
        b"\r\n--" + boundary + b"--\r\n",
        b"--" + boundary,
        b"\n--" + boundary + b"\n",
        b"\r--" + boundary + b" \r\n",
    )
    noise = noises[rng.randrange(len(noises))]
    pos = _position(rng, body, focus) if body else 0
    return ct, body[:pos] + noise + body[pos:], f"insert {noise!r} at {pos}"


def _delete_slice(rng, ct, body, boundary, focus):
    if not body:
        return _flip(rng, ct, body, boundary, focus)
    pos = _position(rng, body, focus)
    size = 1 + rng.randrange(8)
    return ct, body[:pos] + body[pos + size :], f"delete {size} bytes at {pos}"


def _duplicate_slice(rng, ct, body, boundary, focus):
    if not body:
        return _flip(rng, ct, body, boundary, focus)
    pos = _position(rng, body, focus)
    size = 1 + rng.randrange(40)
    return ct, body[: pos + size] + body[pos : pos + size] + body[pos + size :], f"repeat {size} bytes at {pos}"


def _repeat_part(rng, ct, body, boundary, focus):
    """Send one part twice: copy from one boundary to the next."""
    marker = b"--" + boundary
    found, pos = [], body.find(marker, _start(body, focus))
    while pos != -1:
        found.append(pos)
        pos = body.find(marker, pos + 1)
    if len(found) < 2:
        return _flip(rng, ct, body, boundary, focus)
    index = rng.randrange(len(found) - 1)
    start, end = found[index], found[index + 1]
    return ct, body[:end] + body[start:end] + body[end:], f"repeat the part at {start}"


def _edit_content_type(rng, ct, body, boundary, focus):
    b = boundary.decode("ascii")
    variants = (
        ct.upper(),
        f'multipart/form-data; boundary="{b}"',
        f"multipart/form-data;boundary={b}; charset=utf-8",
        f"multipart/form-data; boundary={b[:-1]}",
        f"multipart/form-data; boundary={b}x",
        "multipart/form-data",
        f"multipart/mixed; boundary={b}",
        f"multipart/form-data; boundary*=utf-8''{b}",
    )
    new = variants[rng.randrange(len(variants))]
    return new, body, f"Content-Type {new!r}"


_MUTATIONS = (
    _flip,
    _flip,
    _delete_break,
    _duplicate_break,
    _swap_break,
    _truncate,
    _edit_header,
    _edit_header,
    _insert_boundary,
    _delete_slice,
    _duplicate_slice,
    _repeat_part,
    _edit_content_type,
)


def _templates() -> list[tuple[str, str, bytes, bytes, int]]:
    """(label, Content-Type, boundary, valid body, where mutations start)."""
    webkit = b"----WebKitFormBoundary7MA4YWxkTrZu0gW"
    rfc = b"Content-Disposition: form-data;\r\n name=\"email\"; filename*=utf-8''%E2%82%AC.eml"
    edge_head = b'--edge\r\nContent-Disposition: form-data; name="email"; filename="m.eml"\r\n\r\n'
    edge_body = (
        edge_head
        + b"a" * (BUFFER_SIZE - 6 - len(edge_head))
        + b'\r\n--edge\r\nContent-Disposition: form-data; name="text"\r\n\r\nhello\r\n--edge--\r\n'
    )
    near_field = multipart(field(b"text", b"a" * (MAX_FORM_MEMORY_SIZE - 10)))
    near_body = sized(MAX_CONTENT_LENGTH - 16)
    return [
        ("a field and a file", CT, B, multipart(field(b"text", b"hello world"), upload()), 0),
        ("two LF fields", CT, B, multipart(field(b"a", b"1"), field(b"b", b"two"), nl=b"\n"), 0),
        ("a CR file", CT, B, multipart(upload(data=b"line1\rline2"), nl=b"\r"), 0),
        (
            "a preamble, a latin-1 field, an epilogue",
            CT,
            B,
            multipart(
                field(b"text", b"caf\xe9", b"Content-Type: text/plain; charset=iso-8859-1"),
                preamble=b"pre\r\n",
                epilogue=b"post\r\n",
            ),
            0,
        ),
        ("an RFC 2231 file", CT, B, multipart(([rfc, b"Content-Type: message/rfc822"], EML), field(b"a%22b", b"q")), 0),
        ("an empty filename and a field", CT, B, multipart(upload(filename=b""), field()), 0),
        (
            "a browser form",
            "multipart/form-data; boundary=" + webkit.decode(),
            webkit,
            multipart(field(), upload(), boundary=webkit),
            0,
        ),
        ("a boundary at the read edge", "multipart/form-data; boundary=edge", b"edge", edge_body, BUFFER_SIZE - 40),
        # Near the limits, so that mutations can cross them; mutations land in the last 120 bytes.
        ("10 parts", CT, B, multipart(*[field(b"f%d" % i, b"v%d" % i) for i in range(10)]), 0),
        ("a field just under the limit", CT, B, near_field, len(near_field) - 120),
        ("a body just under 1 MiB", CT, B, near_body, len(near_body) - 120),
    ]


def random_cases(seen: set[tuple[str, bool, bytes]]) -> list[Case]:
    """RANDOM_CASES mutations of the templates: 1 to 3 mutations each, none equal to an earlier case."""
    rng = random.Random(SEED)
    templates = _templates()
    cases: list[Case] = []
    while len(cases) < RANDOM_CASES:
        label, ct, boundary, body, focus = templates[rng.randrange(len(templates))]
        steps = []
        for _ in range(1 + rng.randrange(3)):
            mutate = _MUTATIONS[rng.randrange(len(_MUTATIONS))]
            ct, body, step = mutate(rng, ct, body, boundary, focus)
            steps.append(step)
        content_length = rng.randrange(2) == 0
        key = (ct, content_length, body)
        if key in seen:
            continue
        seen.add(key)
        name = f"random {len(cases) + 1:03d} from {label}: " + "; ".join(steps)
        cases.append(Case(name, ct, body, content_length))
    return cases


# The file.


def all_cases() -> list[Case]:
    cases = hand_written()
    names = [case.name for case in cases]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise RuntimeError(f"hand-written case names used twice: {duplicates}")
    return cases + random_cases({(case.content_type, case.content_length, case.body) for case in cases})


def case_record(case: Case) -> dict:
    record = {
        "name": case.name,
        "content_type": case.content_type,
        "content_length": case.content_length,
        "body": pieces(case.body),
    }
    record.update(werkzeug_result(case))
    return record


def render(records: list[dict] | None = None) -> str:
    """The case file's text: one case per line, keys sorted, ASCII only, LF line ends."""
    check_werkzeug()
    if records is None:
        records = [case_record(case) for case in all_cases()]
    lines = ["{", ' "cases": [']
    lines.append(",\n".join("  " + json.dumps(record, sort_keys=True, ensure_ascii=True) for record in records))
    lines.append(" ],")
    lines.append(' "limits": ' + json.dumps(LIMITS, sort_keys=True) + ",")
    lines.append(' "werkzeug": ' + json.dumps(WERKZEUG))
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=OUTPUT, help="where to write the case file")
    args = parser.parse_args(argv)
    try:
        check_werkzeug()
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1
    records = [case_record(case) for case in all_cases()]
    text = render(records)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(text.encode("ascii"))
    print(f"{args.output}: {len(records)} cases, {len(text):,} bytes")
    print("outcome / reason: all, hand-written, random")
    counts = Counter((record["outcome"], record["reason"] or "") for record in records)
    randoms = Counter((r["outcome"], r["reason"] or "") for r in records if r["name"].startswith("random "))
    for outcome, reason in sorted(counts):
        label = f"{outcome} / {reason}" if reason else outcome
        everything, random_ = counts[outcome, reason], randoms[outcome, reason]
        print(f"  {label}: {everything}, {everything - random_}, {random_}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
