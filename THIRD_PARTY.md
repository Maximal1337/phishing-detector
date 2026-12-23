# Third-party code in this repository

Code that was copied or ported into this repository from another project, with its licence. Dependencies that are
only installed (the Python, npm and Gradle packages in the lock files) are not listed here: each has its own
licence. The API image carries a copy of this file next to the jar, at `/app/THIRD_PARTY.md`.

## Werkzeug 3.1.9 (BSD-3-Clause)

The Java API reads multipart forms with a port of Werkzeug's own form parser, so that it treats every upload exactly
as the submitted version, a Flask app, did. Source: Werkzeug 3.1.9, https://github.com/pallets/werkzeug, by Pallets.

Ported to Java, each file with the notice below and the Werkzeug file and lines it follows:

| File in this repository | Ported from (Werkzeug 3.1.9) |
|---|---|
| `backend/src/main/java/phishdet/web/multipart/FormDataParser.java` | `werkzeug/formparser.py` (FormDataParser, multipart only) |
| `backend/src/main/java/phishdet/web/multipart/MultiPartParser.java` | `werkzeug/formparser.py` (MultiPartParser, `_chunk_iter`) |
| `backend/src/main/java/phishdet/web/multipart/MultipartDecoder.java` | `werkzeug/sansio/multipart.py`, `werkzeug/datastructures/headers.py` |
| `backend/src/main/java/phishdet/web/multipart/LimitedStream.java` | `werkzeug/wsgi.py` (`get_input_stream`, LimitedStream) |
| `backend/src/main/java/phishdet/web/multipart/OptionsHeader.java` | `werkzeug/http.py` (`parse_options_header`, `unquote_header_value`) |

Changed: ported to Java. The other files of that package (PythonCodecs, ReceiveBuffer, MultipartForm, InvalidForm,
TooLarge, ClientDisconnected) were written for this project and copy no Werkzeug code.

```
Copyright 2007 Pallets

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1.  Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.

2.  Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

3.  Neither the name of the copyright holder nor the names of its
    contributors may be used to endorse or promote products derived from
    this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
