package phishdet.web;

import java.util.Map;

import org.springframework.boot.availability.ApplicationAvailability;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Two questions that need no sign-in. Neither looks at the database, so its failover takes no instance away from people. */
@RestController
public class HealthController {

    private final ApplicationAvailability availability;

    HealthController(ApplicationAvailability availability) {
        this.availability = availability;
    }

    /** Does it answer at all? Exactly {"status":"ok"}. The container's own check asks this and replaces a silent instance. */
    @GetMapping("/healthz")
    public ResponseEntity<Map<String, String>> healthz() {
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(Map.of("status", "ok"));
    }

    /**
     * May people come? The load balancer asks this: 503 until its own first calls are done (AppConfig.readyWhenWarm). An
     * instance that is told to stop takes no new connections at all. On the same port and threads as people's requests: if
     * those hang, this does too.
     */
    @GetMapping("/readyz")
    public ResponseEntity<Map<String, String>> readyz() {
        return availability.getReadinessState() == ReadinessState.ACCEPTING_TRAFFIC ? healthz()
                : ApiErrors.body(HttpStatus.SERVICE_UNAVAILABLE, "not ready");
    }
}
