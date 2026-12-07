plugins {
    `java-library`
    application
    `maven-publish`
    id("com.diffplug.spotless") version "8.12.0"
    id("com.github.spotbugs") version "6.5.15"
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
    withSourcesJar()
    withJavadocJar()
}

repositories {
    mavenCentral()
}

// Every resolved dependency, the build's own tools included, is locked in gradle.lockfile and
// buildscript-gradle.lockfile, so that the nightly scan checks the versions a build actually uses. After a version
// change: ./gradlew resolveAndLockAll --write-locks
dependencyLocking {
    lockAllConfigurations()
}

buildscript {
    configurations.classpath {
        resolutionStrategy.activateDependencyLocking()
    }
}

tasks.register("resolveAndLockAll") {
    notCompatibleWithConfigurationCache("resolves every configuration")
    doFirst {
        require(gradle.startParameter.isWriteDependencyLocks) { "run with --write-locks" }
    }
    doLast {
        configurations.filter { it.isCanBeResolved }.forEach { it.resolve() }
    }
}

// The formatter settings and import order of openHAB, which the add-on on top of this library uses too.
val codestyle = configurations.create("codestyle")

dependencies {
    codestyle("org.openhab.tools:openhab-codestyle:0.18.0") { isTransitive = false }
    // Validates audit entries against the audit schemas of the specification (SPEC-v0 section 9.4). Version 2 is the
    // line built on Jackson 2, which openHAB ships.
    implementation("com.networknt:json-schema-validator:2.0.8")
    // The Jackson that networknt 2.0.8 asks for (2.22.1) has known vulnerabilities; the newest 2.22 patch fixes them.
    implementation(platform("com.fasterxml.jackson:jackson-bom:2.22.4"))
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

val codestyleDir = layout.buildDirectory.dir("codestyle")
val extractCodestyle =
    tasks.register<Sync>("extractCodestyle") {
        from(zipTree(codestyle.singleFile)) {
            include("openhab_codestyle.xml")
        }
        into(codestyleDir)
    }

spotless {
    java {
        eclipse("4.41").configFile(codestyleDir.get().file("openhab_codestyle.xml"))
        removeUnusedImports()
        // The order of openhab.importorder in the same artifact.
        importOrder("java", "javax", "org", "com", "")
        endWithNewline()
    }
    kotlinGradle {
        ktlint()
    }
}

tasks.matching { it.name.startsWith("spotless") }.configureEach {
    dependsOn(extractCodestyle)
}

spotbugs {
    toolVersion = "4.10.5"
    effort = com.github.spotbugs.snom.Effort.MAX
}

tasks.javadoc {
    // Keep every doclint check except the one for members without a comment.
    (options as StandardJavadocDocletOptions).addStringOption("Xdoclint:all,-missing", "-quiet")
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
    systemProperty(
        "spec.dir",
        layout.projectDirectory
            .dir("spec")
            .asFile.absolutePath,
    )
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.SHORT
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "home-mandate"
            from(components["java"])
            pom {
                name = "home-mandate-java"
                description = project.description
                url = "https://github.com/smitopher/spec-java"
                licenses {
                    license {
                        name = "Apache-2.0"
                        url = "https://www.apache.org/licenses/LICENSE-2.0"
                    }
                }
                developers {
                    developer {
                        id = "smitopher"
                        name = "Christopher Smith"
                    }
                }
                scm {
                    url = "https://github.com/smitopher/spec-java"
                    connection = "scm:git:https://github.com/smitopher/spec-java.git"
                }
            }
        }
    }
    repositories {
        // The Maven registry of GitHub Packages for this repository. The release workflow passes its token.
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/smitopher/spec-java")
            credentials {
                username = System.getenv("GITHUB_ACTOR")
                password = System.getenv("GITHUB_TOKEN")
            }
        }
    }
}
