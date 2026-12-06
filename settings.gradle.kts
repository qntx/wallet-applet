pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        mavenCentral()
        maven("https://mvn.javacard.pro/maven/") {
            name = "javacard.pro"
            content { includeGroup("com.github.martinpaljak") }
        }
    }

    // BouncyCastle's jdk18on jars (bcprov, bcpkix, bcutil, ...) only work from one release:
    // GlobalPlatformPro pulls bcpkix and bcutil in transitively, so the family is aligned.
    components {
        all {
            if (id.group == "org.bouncycastle" && id.name.endsWith("-jdk18on")) {
                belongsTo("org.bouncycastle:bouncycastle-jdk18on:${id.version}")
            }
        }
    }
}

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

rootProject.name = "wallet-applet"

include("applet", "sim", "host", "tests", "tools")
