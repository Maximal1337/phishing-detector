import org.springframework.boot.gradle.plugin.SpringBootPlugin

buildscript {
    // The plugin classpath is locked as well (buildscript-gradle.lockfile), strictly: a missing entry fails the build.
    configurations.classpath { resolutionStrategy.activateDependencyLocking() }
    dependencyLocking { lockMode = LockMode.STRICT }
}

plugins {
    java
    id("org.springframework.boot") version "4.2.0"
}

group = "phishdet"
version = "0.1.0"

java {
    // Compiled for Java 25 by the JDK in the build image (eclipse-temurin, pinned by digest).
    sourceCompatibility = JavaVersion.VERSION_25
    targetCompatibility = JavaVersion.VERSION_25
}

// Every configuration resolves exactly the versions in gradle.lockfile; a version change needs --write-locks.
// Artifacts are checked against gradle/verification-metadata.xml (sha256).
dependencyLocking {
    lockAllConfigurations()
    lockMode = LockMode.STRICT
}

dependencies {
    // Spring Boot's BOM as a Gradle platform: the versions of everything below come from it.
    implementation(platform(SpringBootPlugin.BOM_COORDINATES))

    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-jdbc")
    implementation("org.flywaydb:flyway-core")
    implementation("org.flywaydb:flyway-database-postgresql")
    implementation("redis.clients:jedis")
    implementation("org.postgresql:postgresql") // its alterUserPassword (migrate/ApiLogin)

    // Amazon Cognito (sign-in, people, roles): the AWS SDK's Cognito client with the JDK's own HTTP client
    // (url-connection-client) instead of its Apache and Netty clients, and Nimbus for the access token's signature.
    // Neither is in Spring Boot's BOM.
    implementation(platform("software.amazon.awssdk:bom:2.61.0"))
    implementation("software.amazon.awssdk:cognitoidentityprovider") {
        exclude(group = "software.amazon.awssdk", module = "apache5-client")
        exclude(group = "software.amazon.awssdk", module = "netty-nio-client")
    }
    implementation("software.amazon.awssdk:url-connection-client")
    implementation("com.nimbusds:nimbus-jose-jwt:10.11.1")

    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
    testImplementation("org.springframework.boot:spring-boot-starter-security-test")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 25
    options.encoding = "UTF-8"
    // Every compiler warning fails the build; -parameters keeps parameter names for Spring's binding.
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror", "-parameters"))
}

// Unit tests: everything except the tests that need compose's PostgreSQL and Valkey (run in the image's test stage).
tasks.test {
    useJUnitPlatform { excludeTags("integration") }
}

// Integration tests: only those, against TEST_DATABASE_URL, TEST_CACHE_URL and the stand-in for Cognito, COGNITO_*
// (compose.test.yml, service java-tests). They fail, never skip, when the variables are missing, so a run reports 0 skipped.
val integrationTest by tasks.registering(Test::class) {
    description = "Runs the tests against compose's PostgreSQL, Valkey and stand-in for Cognito."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("integration") }
    shouldRunAfter(tasks.test)
}

tasks.withType<Test>().configureEach {
    testLogging {
        events("failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
    addTestListener(object : TestListener {
        override fun beforeSuite(suite: TestDescriptor) {}
        override fun beforeTest(testDescriptor: TestDescriptor) {}
        override fun afterTest(testDescriptor: TestDescriptor, result: TestResult) {}
        override fun afterSuite(suite: TestDescriptor, result: TestResult) {
            if (suite.parent == null) {
                println("${name}: ${result.testCount} tests, ${result.successfulTestCount} passed, " +
                    "${result.failedTestCount} failed, ${result.skippedTestCount} skipped")
            }
        }
    })
}

// The image's deps stage: download and verify every locked dependency once, so later stages build --offline.
tasks.register("resolveDependencies") {
    description = "Downloads and verifies every locked dependency; compiles nothing."
    val resolvable = configurations.filter { it.isCanBeResolved }
    doLast { resolvable.forEach { it.resolve() } }
}

// Only the executable jar (bootJar) is built, under a fixed name for the Dockerfile.
tasks.jar {
    enabled = false
}

tasks.bootJar {
    archiveFileName = "phishdet-api.jar"
}
