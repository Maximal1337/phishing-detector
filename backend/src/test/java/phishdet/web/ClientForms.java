package phishdet.web;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/**
 * The forms real clients send, written byte by byte, each with the bytes that are scanned: the file as it is on the
 * person's disk, or the text in UTF-8. A form with a {@code limitation} is one that Tomcat reads otherwise than the client
 * meant; the limitation says how, and {@code scanned} holds what is scanned then.
 */
final class ClientForms {

    /** {@code scanned} is null when nothing is scanned: the answer is then a 400, or a 413 when {@code tooLarge} names one. */
    record Form(String client, String what, String contentType, byte[] body, byte[] scanned, String tooLarge, String limitation) {
        String name() {
            return client + ": " + what + (limitation == null ? "" : " (known limitation: " + limitation + ")");
        }
    }

    static final byte[] MAIL = utf8("From: Аня <a@example.com>\r\nSubject: Привет\r\n\r\nтело\r\n");
    static final byte[] TEXT = utf8("Grüße,\r\nпривет\r\n");
    static final byte[] NONE = new byte[0];

    /** How a client writes a part's headers; {@code file} is the file name's bytes, null for a text field. */
    private interface Headers {
        String of(String field, String file);
    }

    private record Client(String name, String boundary, boolean quoted, Headers headers) {
        String contentType() {
            return "multipart/form-data; boundary=" + (quoted ? '"' + boundary + '"' : boundary);
        }
    }

    // Chrome and Safari, and Firefox: the HTML standard's algorithm. Only LF, CR and the quote are escaped in a name.
    private static final Headers BROWSER = (field, file) -> disposition(field, file)
            + (file == null ? "" : "\r\nContent-Type: " + (file.isEmpty() ? "application/octet-stream" : "message/rfc822"));
    private static final Client CHROME = new Client("Chrome", "----WebKitFormBoundary7MA4YWxkTrZu0gWx", false, BROWSER);
    private static final Client FIREFOX = new Client("Firefox", "----geckoformboundary1b2c3d4e5f60718293a4b5c6d7e8f901", false,
            BROWSER);
    private static final Client OLD_FIREFOX = new Client("Firefox before 2024",
            "---------------------------9051914041544843365972754266", false, BROWSER);
    private static final Client CURL = new Client("curl", "------------------------oqbZ1n4sza850F0IOGdq4S", false,
            (field, file) -> disposition(field, file) + (file == null ? "" : "\r\nContent-Type: application/octet-stream"));
    private static final Client REQUESTS = new Client("requests", "2f7a3b8c9d0e1f2a3b4c5d6e7f809112", false, ClientForms::disposition);
    // .NET's MultipartFormDataContent: a quoted boundary, names without quotes when they can be, and both file names.
    private static final Client DOTNET = new Client(".NET", "0f8fad5b-d9cb-469f-a165-70867728950e", true, (field, file) -> file == null
            ? "Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: form-data; name=" + field
            : "Content-Disposition: form-data; name=" + field + "; filename=" + dotnetName(file) + "; filename*=utf-8''"
                    + URLEncoder.encode(file, StandardCharsets.UTF_8).replace("+", "%20"));
    private static final List<Client> ALL = List.of(CHROME, FIREFOX, OLD_FIREFOX, CURL, REQUESTS, DOTNET);

    private record Part(String field, String file, byte[] data) {
    }

    private ClientForms() {
    }

    static List<Form> all() {
        var forms = new ArrayList<Form>();
        for (var client : ALL) {
            contents(client, forms);
            names(client, forms);
        }
        // curl with --form-escape, and before 7.81: a backslash before a quote or a backslash.
        var type = CURL.contentType();
        for (var escaped : List.of("a\\\"b.eml", "ends\\\\")) {
            forms.add(new Form("curl --form-escape", "file name " + escaped, type,
                    body(CURL, new Part("email", escaped, MAIL)), MAIL, null, null));
        }
        // A name in the encoding of the terminal (windows-1251), which isn't UTF-8.
        var notUtf8 = body(CURL, new Part("email", "NAME", MAIL));
        forms.add(new Form("curl", "file name not in UTF-8", type, replace(notUtf8, utf8("NAME"),
                "письмо.eml".getBytes(Charset.forName("windows-1251"))), MAIL, null, null));
        // Text in another charset, named by the part: curl -F 'text=<file;type=...', and .NET's StringContent with an encoding.
        for (var charset : List.of("iso-8859-1", "windows-1251")) {
            var text = charset.equals("iso-8859-1") ? "Grüße" : "привет";
            var scanned = utf8(charset.equals("iso-8859-1") ? "Gr\ufffd\ufffde" : "\ufffd".repeat(6)); // read as UTF-8
            var limitation = "a part's charset isn't read";
            var encoded = text.getBytes(Charset.forName(charset));
            var part = new Part("text", null, encoded);
            var what = "text in " + charset + " that says so";
            forms.add(new Form("curl", what, type, replace(body(CURL, part), utf8("name=\"text\"\r\n"),
                    utf8("name=\"text\"\r\nContent-Type: text/plain; charset=" + charset + "\r\n")), scanned, null, limitation));
            forms.add(new Form(".NET", what, DOTNET.contentType(), replace(body(DOTNET, part), utf8("charset=utf-8"),
                    utf8("charset=" + charset)), scanned, null, limitation));
        }
        forms.add(new Form("requests", "only filename*", type, replace(notUtf8, utf8("filename=\"NAME\""),
                utf8("filename*=utf-8''%D0%BF%D0%B8%D1%81%D1%8C%D0%BC%D0%BE.eml")), MAIL, null, null));
        return forms;
    }

    private static void contents(Client client, List<Form> forms) {
        add(forms, client, "file", MAIL, null, new Part("email", "m.eml", MAIL));
        add(forms, client, "text with CRLF and non-ASCII", TEXT, null, new Part("text", null, TEXT));
        add(forms, client, "text that starts and ends with empty lines", utf8("\r\n\r\nhello\r\n\r\n"), null,
                new Part("text", null, utf8("\r\n\r\nhello\r\n\r\n")));
        if (client.headers() != BROWSER) { // a browser turns every line break of a text field into CRLF; these send it as it is
            add(forms, client, "text with LF line ends", utf8("one\ntwo\n"), null, new Part("text", null, utf8("one\ntwo\n")));
        }
        add(forms, client, "file, then text", MAIL, null, new Part("email", "m.eml", MAIL), new Part("text", null, TEXT));
        add(forms, client, "text, then file", MAIL, null, new Part("text", null, TEXT), new Part("email", "m.eml", MAIL));
        add(forms, client, "file and empty text", MAIL, null, new Part("email", "m.eml", MAIL), new Part("text", null, NONE));
        add(forms, client, "empty file", null, null, new Part("email", "empty.eml", NONE));
        add(forms, client, "empty file and text", null, null, new Part("email", "empty.eml", NONE), new Part("text", null, TEXT));
        add(forms, client, "file with every byte value", everyByte(), null, new Part("email", "m.eml", everyByte()));
        if (client.headers() == BROWSER) { // a file input without a file; the others send no such part
            add(forms, client, "no file chosen, and text", TEXT, null, new Part("email", "", NONE), new Part("text", null, TEXT));
            add(forms, client, "no file chosen, no text", null, null, new Part("email", "", NONE), new Part("text", null, NONE));
        }
        var ascii = filled('y', ScanInput.MAX_TEXT_FIELD_BYTES);
        add(forms, client, "text of 500,000 bytes", ascii, null, new Part("text", null, ascii));
        var cyrillic = utf8("я".repeat(250_000));
        add(forms, client, "text of 500,000 bytes, non-ASCII", cyrillic, null, new Part("text", null, cyrillic));
        add(forms, client, "text of 500,001 bytes", null, Requests.TEXT_TOO_LARGE, new Part("text", null, filled('y', 500_001)));
        int around = body(client, new Part("email", "big.eml", NONE)).length;
        var largest = filled('x', 1_048_575 - around);
        add(forms, client, "body of 1,048,575 bytes", largest, null, new Part("email", "big.eml", largest));
        add(forms, client, "body of 1,048,576 bytes", null, Requests.UPLOAD_TOO_LARGE,
                new Part("email", "big.eml", filled('x', 1_048_576 - around)));
    }

    private static void names(Client client, List<Form> forms) {
        var names = new ArrayList<>(List.of("письмо.eml", "漢字.eml", "a(1).eml", "a b.eml", "a;b=c.eml", "a\\b.eml", "ends\\",
                "h".repeat(255), "я".repeat(255), "漢".repeat(255), "=?UTF-8?B?0YLQtdGB0YI=?=.eml", "=?UTF-8?B?0YLQtdGB0YI=?=", "=?UTF-8?B?***?=",
                "=?UTF-8?B?***?=.eml", "=?UTF-8?Q??=", "=?x?=", "q=?x.eml", "%22.eml", " ", " m.eml "));
        if (client != DOTNET) { // .NET refuses a quote in a name
            names.add("a\"b.eml");
        }
        for (var name : names) {
            var shown = name.length() > 60 ? name.length() + " times " + name.charAt(0) : name;
            var form = body(client, new Part("email", name, MAIL), new Part("text", null, TEXT));
            var what = "file name [" + shown + "]";
            if (name.startsWith("=?UTF-8?B?***?=")) { // looks like an encoded word (RFC 2047) but isn't one
                forms.add(new Form(client.name(), what, client.contentType(), form, null, null, "the form is refused"));
            } else if (name.equals(" ") || (name.equals("=?UTF-8?Q??=") && client != DOTNET)) { // .NET names it in filename* too
                forms.add(new Form(client.name(), what, client.contentType(), form, TEXT, null, "it counts as no file chosen"));
            } else {
                forms.add(new Form(client.name(), what, client.contentType(), form, MAIL, null, null));
            }
        }
    }

    private static void add(List<Form> forms, Client client, String what, byte[] scanned, String tooLarge, Part... parts) {
        forms.add(new Form(client.name(), what, client.contentType(), body(client, parts), scanned, tooLarge, null));
    }

    private static byte[] body(Client client, Part... parts) {
        var out = new ByteArrayOutputStream();
        for (var part : parts) {
            out.writeBytes(utf8("--" + client.boundary() + "\r\n" + client.headers().of(part.field(), part.file()) + "\r\n\r\n"));
            out.writeBytes(part.data());
            out.writeBytes(utf8("\r\n"));
        }
        out.writeBytes(utf8("--" + client.boundary() + "--\r\n"));
        return out.toByteArray();
    }

    private static String disposition(String field, String file) {
        return "Content-Disposition: form-data; name=\"" + field + "\"" + (file == null ? ""
                : "; filename=\"" + (file.startsWith("a\\\"") ? file : file.replace("\"", "%22")) + "\"");
    }

    private static String dotnetName(String name) {
        if (!StandardCharsets.US_ASCII.newEncoder().canEncode(name)) {
            return "\"=?utf-8?B?" + Base64.getEncoder().encodeToString(utf8(name)) + "?=\"";
        }
        return name.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]+") ? name : '"' + name + '"';
    }

    static byte[] filled(char filler, int length) {
        var bytes = new byte[length];
        Arrays.fill(bytes, (byte) filler);
        return bytes;
    }

    private static byte[] everyByte() {
        var bytes = new byte[1024];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) i;
        }
        return bytes;
    }

    private static byte[] replace(byte[] in, byte[] old, byte[] with) {
        var latin = StandardCharsets.ISO_8859_1; // one character per byte
        return new String(in, latin).replace(new String(old, latin), new String(with, latin)).getBytes(latin);
    }

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
