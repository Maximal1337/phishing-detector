# The API image (build context: the repository root; allow-list in backend/Dockerfile.dockerignore).
#   web      the React UI: npm ci without install scripts, type check, lint, tests, production build
#   deps     the JDK with the Gradle wrapper and every locked dependency, checked against verification-metadata.xml
#   test     the Java unit tests (docker build --target test); compose's java-tests service runs the integration tests
#   build    the executable jar, with the UI in static/, unpacked into a small jar and its libraries
#   runtime  the JRE and these jars only: no JDK, Node, Gradle, curl or wget; user 10001
# Every base image is pinned by digest (the newest of its tag that was at least 7 days old).

FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
# .npmrc: min-release-age, ignore-scripts, no git or tarball dependencies.
RUN npm ci --ignore-scripts
COPY frontend/ ./
RUN npm run typecheck && npm run lint && npm run test && npm run build && npm run check:dist

FROM eclipse-temurin:25.0.5.1_2-jdk-noble@sha256:e1a6ad3d4280bd8c0e501c240b51c85534caf2322a2ae9156fc64ed263f3892f AS deps
ENV GRADLE_USER_HOME=/opt/gradle-home
RUN mkdir -p /opt/gradle-home /work && chown 10001:10001 /opt/gradle-home /work
USER 10001
WORKDIR /work
COPY --chown=10001:10001 backend/gradlew backend/settings.gradle.kts backend/build.gradle.kts backend/gradle.properties \
     backend/gradle.lockfile backend/buildscript-gradle.lockfile ./
COPY --chown=10001:10001 backend/gradle/ gradle/
# The wrapper checks the distribution's sha256 (gradle-wrapper.properties); Gradle checks every artifact's sha256.
RUN ./gradlew --no-daemon resolveDependencies

FROM deps AS test
COPY --chown=10001:10001 backend/src/ src/
RUN ./gradlew --no-daemon --offline test
CMD ["./gradlew", "--no-daemon", "--offline", "integrationTest"]

FROM test AS build
COPY --from=web --chown=10001:10001 /web/dist/ src/main/resources/static/
# Unpacked, because Spring Boot's loader of jars within a jar can stop the API for good. A virtual thread that waits for
# the file gives its carrier back and keeps the loader's lock; the threads that load classes meanwhile wait for the lock and
# keep theirs. With all eight kept nobody goes on, /healthz neither: it happened to 5 of 50 fresh containers that got many
# requests at once. The JDK's own class loader reads the unpacked jars, and doesn't give its carrier back.
RUN ./gradlew --no-daemon --offline bootJar && java -Djarmode=tools -jar build/libs/phishdet-api.jar extract --destination build/app

FROM eclipse-temurin:25.0.5.1_2-jre-noble@sha256:22979b66470fe2b26bfe2716793388ddcc131cc6965772f1d0383c8154138fdd AS runtime
# The JRE image has neither curl nor wget (checked 2026-12-18).
WORKDIR /app
# phishdet-api.jar and lib/. Owned by root: the app's user can read the jars but not change them.
COPY --from=build --chown=0:0 /work/build/app/ /app/
# For DB_SSLROOTCERT on AWS (backend/rds-ca/README.md).
COPY --chown=0:0 --chmod=0444 backend/rds-ca/eu-north-1-bundle.pem /app/rds-ca.pem
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION}
USER 10001
EXPOSE 8000
# The probe needs no tool: bash opens the socket itself, and only {"status":"ok"} counts as healthy. Every 10 s,
# unhealthy after 3 failures in a row; the first 120 s are the JVM's start-up (up to 91 s on half a CPU). The same time
# stands in infra/service/tasks.tf, because ECS ignores this line.
HEALTHCHECK --interval=10s --timeout=3s --start-period=120s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8000 && printf 'GET /healthz HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q '\"status\":\"ok\"' <&3"]
# JVM options on the command line, not in JAVA_TOOL_OPTIONS: that variable makes the JVM print a plain-text line on
# start, and every line of this service must be JSON. Heap: half of the container's memory limit (the default is a quarter).
# Large mails fill whatever heap there is, and the JVM's other memory and the connections' buffers need about 400 MB
# more: with 75 % of 1 GB the kernel killed the container. Out of heap, the JVM exits instead of running on half-broken;
# temporary files go to the /tmp tmpfs.
# Stack traces of 10 lines, not 1024: a 1 MiB form can make Tomcat throw and catch about 350,000 exceptions while it reads
# the parts' headers, and most of their cost is the trace (2.9 s, 0.6 s with this). The log has only class names anyway.
# Eight threads carry the virtual ones that serve the requests. By default there is one per processor, so one alone on half a
# processor, and a virtual thread that computes gives way to no other: while it read a costly form (a second), nobody else
# was served, the health check neither. The system shares the processor among eight.
# The Serial collector and one processor, as on half a CPU here, where all of this was measured. Fargate limits a task by
# shares, which Java doesn't read: it would count the host's processors there, and from 2 GB on take another collector.
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=50", "-XX:+UseSerialGC", "-XX:ActiveProcessorCount=1", "-XX:+ExitOnOutOfMemoryError", \
    "-XX:MaxJavaStackTraceDepth=10", "-Djdk.virtualThreadScheduler.parallelism=8", "-Djava.io.tmpdir=/tmp", \
    "-jar", "/app/phishdet-api.jar"]
