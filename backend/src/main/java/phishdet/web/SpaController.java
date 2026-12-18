package phishdet.web;

import java.io.IOException;
import java.util.Map;

import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The React UI's three routes all answer with its index.html; its hashed files are served under /assets/
 * (config/WebConfig). Nothing else is static: /static/* of the old UI is gone (difference 10). On Flask /history and
 * /dashboard are 404 (difference 14).
 */
@RestController
public class SpaController {

    private static final ClassPathResource INDEX = new ClassPathResource("static/index.html");

    @GetMapping({"/", "/history", "/dashboard"})
    public ResponseEntity<?> index() throws IOException {
        if (!INDEX.exists()) { // a build without the UI (the unit tests)
            return ResponseEntity.status(HttpStatus.NOT_FOUND).contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("error", "not found"));
        }
        try (var in = INDEX.getInputStream()) {
            return ResponseEntity.ok().contentType(new MediaType(MediaType.TEXT_HTML, java.nio.charset.StandardCharsets.UTF_8))
                    .body(in.readAllBytes());
        }
    }
}
