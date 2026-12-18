// Plugins and dependencies both come from Maven Central; no other repository is allowed (README, "Supply chain").
// The Gradle Plugin Portal is not used: it serves its own copy of plugin marker POMs, whose hashes differ from the
// files Maven Central publishes. A repository declared in a build script fails the build.
pluginManagement {
    repositories { mavenCentral() }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories { mavenCentral() }
}

rootProject.name = "phishdet-api"
