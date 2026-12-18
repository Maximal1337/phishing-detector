/*
 * Copyright 2007 Pallets
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1.  Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *
 * 2.  Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
 *
 * 3.  Neither the name of the copyright holder nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Ported from Werkzeug 3.1.9 werkzeug/formparser.py (FormDataParser, multipart only); changed: ported to Java.
 */
package phishdet.web.multipart;

import java.util.Map;

/**
 * Werkzeug's FormDataParser, multipart path only (urlencoded bodies are read by phishdet.web.ScanInput). Flask's
 * Request makes it silent: a form it can't read is empty. A test makes it not silent to see Werkzeug's error text.
 */
public final class FormDataParser {

    private final int maxFormMemorySize;
    private final int maxFormParts;
    private final boolean silent;

    /** werkzeug 3.1.9 formparser.py:178-200, without a stream factory or a dict class. */
    public FormDataParser(int maxFormMemorySize, int maxFormParts, boolean silent) {
        this.maxFormMemorySize = maxFormMemorySize;
        this.maxFormParts = maxFormParts;
        this.silent = silent;
    }

    /**
     * werkzeug 3.1.9 formparser.py:218-257, parse.
     *
     * @param stream the body, from {@link LimitedStream#getInputStream}
     * @param mimetype the Content-Type's value, lower-cased (Werkzeug's Request.mimetype)
     * @param options the Content-Type's parameters (Request.mimetype_params)
     * @throws InvalidForm only when not silent
     * @throws TooLarge a 413, silent or not
     * @throws ClientDisconnected reading the body failed: a 400, silent or not (it isn't a ValueError)
     */
    public MultipartForm parse(LimitedStream stream, String mimetype, Map<String, String> options) {
        if (mimetype.equals("application/x-www-form-urlencoded")) {
            throw new UnsupportedOperationException("urlencoded bodies are read by ScanInput");
        }
        if (!mimetype.equals("multipart/form-data")) {
            // werkzeug 3.1.9 formparser.py:245-246: any other type is no form
            return MultipartForm.EMPTY;
        }
        try {
            return parseMultipart(stream, options); // werkzeug 3.1.9 formparser.py:251-252
        } catch (InvalidForm error) {
            // werkzeug 3.1.9 formparser.py:253-255: a ValueError is raised only when not silent
            if (!silent) {
                throw error;
            }
        }
        return MultipartForm.EMPTY; // werkzeug 3.1.9 formparser.py:257
    }

    /** werkzeug 3.1.9 formparser.py:259-278, _parse_multipart. */
    private MultipartForm parseMultipart(LimitedStream stream, Map<String, String> options) {
        var parser = new MultiPartParser(maxFormMemorySize, maxFormParts);
        // werkzeug 3.1.9 formparser.py:272-275: the boundary must be ASCII (otherwise Python's UnicodeEncodeError, a
        // ValueError) and not empty.
        var boundary = PythonCodecs.encodeAscii(options.getOrDefault("boundary", ""));
        if (boundary.length == 0) {
            throw new InvalidForm("Missing boundary");
        }
        return parser.parse(stream, boundary); // werkzeug 3.1.9 formparser.py:277
    }
}
