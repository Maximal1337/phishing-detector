// Plugins and dependencies both come from Maven Central; no other repository is allowed (README, "Updating the dependency locks").
// The Gradle Plugin Portal is not used: it serves its own copy of plugin marker POMs, whose hashes differ from the
// files Maven Central publishes. A repository declared in a project fails the build (FAIL_ON_PROJECT_REPOS); one in a
// buildscript block is not covered by that, but dependency verification rejects any artifact it doesn't know.
pluginManagement {
    repositories { mavenCentral() }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories { mavenCentral() }
}

rootProject.name = "phishdet-api"
