# QSTP Implementation Assurance

QRCS Corporation | Public proof-of-concept edition

This directory records implementation qualification for the public Quantum Secure Tunneling Protocol (QSTP) library and native regression tests. The design literature is maintained on the QRCS corporate website: [Technical Specification](https://qrcscorp.ca/documents/specification/qstp_specification.pdf), [Formal Analysis](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) and [Executive Summary](https://qrcscorp.ca/documents/summary/qstp_summary.pdf).

## Integrated engineering qualification

QPA-QSTP-02 closed the engineering review on 25 December 2026. The verified native build passed on Linux, macOS and Windows; CodeQL completed on all three operating systems. The [engineering review](EngineeringReview.md) identifies the exact tested revisions, qualification scope and distribution cleanup. The separate protocol assurance campaign records its own analytical and profile results.

## Evidence index

| Record | Scope | Provenance |
|---|---|---|
| [Engineering review](EngineeringReview.md) | Current native build, CodeQL and engineering disposition | Verified workflow/job records and source reconciliation |
| [Test inventory](Tests/README.md) | Public native regression project | Inspected repository tree and CMake |
| [GitHub CI results](Results/CI-20261207.csv) | Earlier three-OS native smoke and CodeQL qualification | Verified workflow/job records |
| [CTest log excerpts](Results/CI-20261207-CTEST.txt) | Earlier native test summaries | Verified GitHub job logs |
| [AP08B/AP08C summary](Results/AP08-REPORTED.csv) | Historical profile qualification | Reported stage results; original source mapping remains open |
| [Evidence manifest](MANIFEST.json) | Baselines and disposition | Machine-readable |
| [SHA-256 inventory](SHA256SUMS.txt) | Retained record integrity | Content hashes |

## Historical records

The earlier GitHub qualification at `be9cc0e6e8755f67ad5c9f7bea970f02169bee91` used QSC revision `9f152147ba5cec62b443753dad9df3e1886da880`. The AP08B/AP08C reported profile and sanitizer results remain associated with their recorded archive baseline. They are not substituted for current-revision execution evidence.

## Evidence handling

`VERIFIED_RECORD` identifies directly inspected execution evidence. `REPORTED` identifies a recorded historical result for which the original artifacts have not been recovered. `OPEN` identifies an outstanding obligation. Record the exact source and dependency revisions, compiler, platform, architecture, ISA, wire profile, test commands, exit status and relevant output. Keep overlapping cohorts separate and retain their original artifacts.

The public repository distribution is governed by [License.txt](../License.txt).
