# Home-Mandate for Java

A Java implementation of the [Home-Mandate Specification](https://github.com/home-mandate/spec).
The code comes from the specification text and its conformance cases, not from a port of the Go or
TypeScript implementations.

**Status:** work in progress. Nothing is released yet, because a person must still review the code.

## Conformance

| Item           | Value                                                                                          |
|----------------|------------------------------------------------------------------------------------------------|
| Specification  | `v0.2.0` (the `spec` submodule is pinned to this tag)                                          |
| Classes passed | `evaluator`, `selection`, `signatures`, `audit`, `audit-anchored`, `pdp` (SPEC-v0 section 8.1) |
| Algorithms     | `EdDSA` with Ed25519 and the optional `ES256`                                                  |

CI runs `mandate-conformance` from the pinned tag on every push and on every pull request: against
the process harness, and for `pdp` against the test PDP over HTTP. The unit tests also run the cases of these classes directly, so a local build
needs no Go toolchain.

## Build

Gradle needs a JDK 17 or later to run. The build itself uses a Java 21 toolchain. If no JDK 21 is
installed, the foojay resolver downloads one. Clone the repository with its submodule, because the
tests read the conformance cases from it:

```bash
git clone --recurse-submodules https://github.com/smitopher/spec-java.git
```

Build the library and run all tests:

```bash
./gradlew build
```

The build also runs Spotless and SpotBugs, and it fails on a formatting difference or a SpotBugs finding.
It also writes a JaCoCo coverage report to `build/reports/jacoco/test/`, and CI shows the totals on the
summary page of each run.
Spotless uses the Eclipse formatter settings and the import order of openHAB, from the
`org.openhab.tools:openhab-codestyle` artifact. Format the code before a commit:

```bash
./gradlew spotlessApply
```

The fuzz tests in `FuzzTests` use [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer). A
normal build runs each target once for every seed, and the seeds are the conformance cases. To fuzz
one target, for example `mandate`, run:

```bash
JAZZER_FUZZ=1 JAZZER_MAX_DURATION=5m ./gradlew test --rerun --tests 'io.github.smitopher.homemandate.fuzz.FuzzTests.mandate'
```

Jazzer saves an input that fails in `src/test/resources/.../FuzzTestsInputs/<target>`. Commit that
file with the fix, so that every later build runs it.

## Run the conformance tool

The process harness of SPEC-v0 section 10.2 reads one JSON request on each line of standard input
and writes one JSON response on each line of standard output. You need a Go toolchain to build the
test tool of the specification and run it against the harness:

```bash
./gradlew installDist
```

```bash
cd spec && go build -o ../mandate-conformance ./cmd/mandate-conformance && cd ..
```

```bash
./mandate-conformance -classes evaluator,selection,signatures,audit,audit-anchored -report report.json -exec build/install/home-mandate-harness/bin/home-mandate-harness
```

The class `pdp` uses the HTTP binding of SPEC-v0 section 10.3. The same program offers it only
with the `--serve-authzen` option, on a loopback address. Both of its resources require a bearer
token, and the program prints the arguments for the test tool. Without `--token`, it makes a random
token:

```bash
build/install/home-mandate-harness/bin/home-mandate-harness --serve-authzen 127.0.0.1:8181
```

```bash
./mandate-conformance -classes pdp -name home-mandate-java -version dev <the printed arguments>
```

The test PDP takes its mandates and directory from the control resource, and it does not enforce
rate limits. Never use it in operation.

## Design

- The JSON parser rejects input that RFC 7493 (I-JSON) does not permit: duplicate member names,
  lone surrogates, noncharacters, bytes that are not UTF-8, and a nesting depth above 32.
- Hand-written code checks the schema of a mandate instead of a general JSON Schema library. Each
  keyword then behaves as the specification says: the code asserts formats, lengths count code
  points, and each pattern must match the whole string.
- Audit entries are checked against the audit schemas of the specification with networknt's JSON Schema
  validator, on Jackson 2, which openHAB ships. The validator sees an entry only after the strict parser read it. Format
  assertions are on, and `date-time` uses this library's RFC 3339 reading instead of the validator's.
- The normative data files (the vocabulary, the forbidden code points, the corrections and the audit schemas)
  are copied unchanged from the pinned tag. A test compares them with the SHA-256 values in
  `conformance/manifest.json`.
- Ed25519 verification is written from RFC 8032 with `BigInteger` arithmetic, not taken from the
  JDK provider. SPEC-v0 section 7.1 fixes choices where libraries differ: no cofactor, `k` reduced
  modulo L, `S` less than L, and no small-order or non-canonical points. Own code makes each choice
  visible.
- ES256 verification is written from FIPS 186-5 the same way, for the same reason. The signature
  is `r || s` in exactly 64 octets, `r` and `s` are between 1 and n − 1, only the lower `s`
  (`s` ≤ n/2) is accepted, and a key whose point is not on the curve verifies nothing.
- The only runtime dependencies are networknt's validator and what it needs: Jackson 2, `com.ethlo.time:itu`
  and SLF4J.

## Releases

[release-please](https://github.com/googleapis/release-please) makes the releases. It reads commit
titles in the [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) form, so each
commit title starts with a type such as `feat:`, `fix:`, `docs:` or `ci:`. After a push to `main`,
the workflow opens or updates a release pull request with the next version and the changelog. A
merge of that pull request tags the release. The workflow then attaches the jars and the harness
distribution to the GitHub release, and publishes the library to GitHub Packages. Before 1.0.0, a
`feat:` commit raises the minor version and a `fix:` commit raises the patch version.

## Use the library

Each release is in the Maven registry of GitHub Packages as `io.github.smitopher:home-mandate`, with
sources and Javadoc jars. GitHub Packages needs a token to read packages, also public ones. Give the
token the `read:packages` scope, and keep it out of the build files. For Maven, add this repository
to the `pom.xml` and a `<server>` with the same `id` to `~/.m2/settings.xml`:

```xml
<repository>
  <id>github-home-mandate</id>
  <url>https://maven.pkg.github.com/smitopher/spec-java</url>
</repository>
```

```xml
<dependency>
  <groupId>io.github.smitopher</groupId>
  <artifactId>home-mandate</artifactId>
  <version>0.2.0</version>
</dependency>
```

For Gradle, add the same URL as a `maven` repository with credentials, and the dependency
`io.github.smitopher:home-mandate:0.2.0`.

Every push to `main` that passes CI is also published as a snapshot of the next patch version, for
example `0.2.1-SNAPSHOT` after the release `0.2.0`. A snapshot can change at any time, so use it
only to test a change before its release. In Maven, the repository then needs
`<snapshots><enabled>true</enabled></snapshots>`.

## License

The code is licensed under Apache 2.0, see [LICENSE](LICENSE), like the code of the specification repository.
The files `vocabulary-v0.json` and `forbidden-codepoints-v0.json` under `src/main/resources` are unchanged copies
from the specification repository, which licenses them under Apache 2.0.
The specification text (`SPEC-*.md`) is licensed under CC BY 4.0, and this repository contains it only through
the `spec` submodule.
The licenses do not cover the name Home-Mandate and its logo.
[TRADEMARKS.md](https://github.com/home-mandate/.github/blob/main/TRADEMARKS.md) says how others may use them,
also in their own implementations.
