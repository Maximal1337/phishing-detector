import org.springframework.boot.gradle.plugin.SpringBootPlugin

buildscript {
    // The plugin classpath is locked as well (buildscript-gradle.lockfile).
    configurations.classpath { resolutionStrategy.activateDependencyLocking() }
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
    runtimeOnly("org.postgresql:postgresql")

    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
    testImplementation("org.springframework.boot:spring-boot-starter-security-test")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 25
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror", "-parameters"))
}

tasks.test {
    useJUnitPlatform()
}

// Only the executable jar (bootJar) is built.
tasks.jar {
    enabled = false
}
