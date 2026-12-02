// buildSrc resolves the kotlin-dsl plugin's Kotlin artifacts. Without this block Gradle looks
// only at plugins.gradle.org, whose Maven Central proxy answered "not found" for
// kotlin-stdlib once and failed a required CI check (review5 R5-07). Maven Central serves the
// same artifacts (verification-metadata.xml pins them by checksum, not by repository); the
// portal stays as the source of the plugin marker.
pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}
