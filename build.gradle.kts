plugins {
    `java-library`
    application
}

group = "io.github.smitopher"
// release-please writes the version to version.txt (see release-please-config.json).
version = file("version.txt").readText().trim()
description = "Java implementation of the Home-Mandate Specification v0, written from the specification text and its conformance cases."

// Java 21 is openHAB's baseline. Gradle compiles, tests and runs the harness with a JDK 21 toolchain; the foojay
// resolver in settings.gradle.kts downloads one when none is installed.
java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.13.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

application {
    // The process harness of SPEC-v0 section 10.2, for mandate-conformance -exec.
    mainClass = "io.github.smitopher.homemandate.harness.Harness"
    applicationName = "home-mandate-harness"
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.jar {
    manifest {
        attributes(
            "Implementation-Title" to "home-mandate-java",
            "Implementation-Version" to project.version,
        )
    }
}

tasks.test {
    useJUnitPlatform()
    // The conformance cases come from the spec submodule, pinned to the tag this library conforms to.
    systemProperty("spec.dir", layout.projectDirectory.dir("spec").asFile.absolutePath)
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.SHORT
    }
}
