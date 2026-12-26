package phishdet.testing;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Requests to the API on a real port, as the contract suite sends them (one connection each, HTTP/1.1). */
public final class Http {

    public record Response(int status, Map<String, List<String>> headers, byte[] body) {
        public String header(String name) {
            return headers.entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name)).findFirst()
                    .map(e -> e.getValue().getFirst()).orElse(null);
        }

        public List<String> all(String name) {
            return headers.entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name))
                    .flatMap(e -> e.getValue().stream()).toList();
        }

        public JsonNode json() {
            return JsonMapper.shared().readTree(body);
        }

        public String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    /** A multipart part: a field when filename is null, a file part otherwise. */
    public record Part(String name, byte[] value, String filename) {
    }

    private final String base;
    private final String cookie;

    /** {@code cookie} is the Cookie header of the calls that don't give their own headers. */
    public Http(int port, String cookie) {
        this.base = "http://127.0.0.1:" + port;
        this.cookie = cookie;
    }

    public Response send(String method, String path, byte[] body, Map<String, String> headers) {
        var builder = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(30))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        headers.forEach(builder::header);
        // Each request uses a fresh connection. Release its worker threads as soon as the body is buffered.
        try (var client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5)).build()) {
            var response = client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
            return new Response(response.statusCode(), response.headers().map(), response.body());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    public Response get(String path) {
        return send("GET", path, null, Map.of("Cookie", cookie));
    }

    public Response get(String path, Map<String, String> headers) {
        return send("GET", path, null, headers);
    }

    public Response post(String path, byte[] body, String contentType, Map<String, String> extra) {
        var headers = new LinkedHashMap<String, String>();
        headers.put("Cookie", cookie);
        headers.put("Content-Type", contentType);
        headers.putAll(extra);
        return send("POST", path, body, headers);
    }

    public Response scanFile(byte[] raw) {
        return multipart(List.of(new Part("email", raw, "mail.eml")), Map.of());
    }

    public Response scanText(String text) {
        return multipart(List.of(new Part("text", text.getBytes(StandardCharsets.UTF_8), null)), Map.of());
    }

    public Response multipart(List<Part> parts, Map<String, String> extra) {
        var boundary = "BOUNDARY0123456789";
        return post("/api/scan", multipartBody(parts, boundary), "multipart/form-data; boundary=" + boundary, extra);
    }

    public static byte[] multipartBody(List<Part> parts, String boundary) {
        var out = new ByteArrayOutputStream();
        for (var part : parts) {
            var disposition = "form-data; name=\"" + part.name() + "\""
                    + (part.filename() == null ? "" : "; filename=\"" + part.filename() + "\"");
            out.writeBytes(("--" + boundary + "\r\nContent-Disposition: " + disposition + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            out.writeBytes(part.value());
            out.writeBytes("\r\n".getBytes(StandardCharsets.UTF_8));
        }
        out.writeBytes(("--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
        return out.toByteArray();
    }
}
