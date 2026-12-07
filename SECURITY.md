# Security

## Report a vulnerability

Do not open a public issue for a flaw that could put a household at risk. Examples are a mandate
that validates although it should not, an evaluation that allows what the specification denies,
and a digest, signature or audit log check that accepts what it should reject.

Report the flaw privately through this repository on GitHub: **Security → Report a
vulnerability** (GitHub private vulnerability reporting). The maintainer answers as soon as
possible, with a target of one week, and discloses the flaw in a coordinated way.

## Scope

The scope is the code in `src/main`. The process harness and the test PDP in the `harness`
package are in scope too. They are test interfaces and must never run in operation (SPEC-v0
section 10.1).

If the cause is an ambiguity or a flaw in the specification itself, report it to the
[specification](https://github.com/home-mandate/spec/security) as well, because it affects
every implementation.

## How fixes are made

Every fix starts with a test that fails. If the conformance cases of the specification did not
catch the flaw, the fix also proposes a case for the specification.

The workflow `.github/workflows/scheduled.yml` checks the dependencies for known vulnerabilities
every night. On the 1st and 15th of every month, it also fuzzes every parser of outside input for
45 minutes each. A failure in either check opens an issue.
