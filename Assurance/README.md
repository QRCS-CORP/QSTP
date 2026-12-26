# QSTP Implementation Assurance

QRCS Corporation | Public proof-of-concept edition | Interim evidence register

This directory records implementation qualification for the public Quantum Secure Tunneling Protocol (QSTP) library and its native regression tests. The design literature is maintained separately: [Technical Specification](https://qrcscorp.ca/documents/specification/qstp_specification.pdf), [Formal Analysis](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) and [Executive Summary](https://qrcscorp.ca/documents/summary/qstp_summary.pdf). Commercial SDK information: [QSTP Enterprise](https://qrcscorp.ca/technology/qstp.html).

## Evidence index

| Record | Scope | Provenance |
|---|---|---|
| [Test inventory](Tests/README.md) | Public native regression project | Inspected repository tree and CMake |
| [GitHub CI results](Results/CI-20261207.csv) | Three operating systems; native smoke and CodeQL | Verified workflow/job records |
| [CTest log excerpts](Results/CI-20261207-CTEST.txt) | Actual native test summaries | Verified GitHub job logs |
| [AP08B/AP08C summary](Results/AP08-REPORTED.csv) | Later QSC(7) public profile qualification | Historical stage reports; raw records pending recovery |
| [Evidence manifest](MANIFEST.json) | Baselines and coverage | Machine-readable |

## Integrated engineering qualification

See the [engineering review](EngineeringReview.md) for the current native build, CodeQL execution and source reconciliation.

## Recorded results

The public GitHub commit `be9cc0e6e8755f67ad5c9f7bea970f02169bee91` passed its native smoke test on Windows, macOS and Ubuntu (one CTest target each). The three CodeQL jobs completed successfully. This establishes workflow completion, not a finding-free security audit. The dependency checkout was pinned to `9f152147ba5cec62b443753dad9df3e1886da880`. Optional PKI fixtures were not configured by the Build workflow.

Later project qualification reported all 17 public fixed profiles passing ordinary native tests (51 selected suites) and ASan/UBSan with leak detection (51 selected suites) against the AP08B/QSC(7) baseline. Representative accelerated builds and Clang scalar runs reported 36/36 selected suites. Those results are kept separately until original artifacts and source hashes are recovered. The current live public header still exposes the earlier 15-entry registry; the results do not certify that commit as the expanded implementation.

## Evidence handling

Each result identifies its edition, source revision or archive baseline, execution environment, scope and provenance. `VERIFIED_RECORD` means a recorded result was directly inspected, not that it was rerun. `REPORTED` identifies a historical stage summary for which the underlying raw evidence is not available in this snapshot. `OPEN` is not a passing result. Preserve original failures and subsequent reruns separately. Do not combine counts from overlapping cohorts or use earlier results as evidence for a later unverified source revision.

For new runs retain the tested commit and QSC commit/archive digest, compiler and version, target OS/architecture, ISA flags, wire profile, test command, exit code and complete result output. Record any skips, deviations and failures. Exclude credentials, private keys, executable binaries, personal data and unrelated build logs. Keep private SDK evidence out of the public repository. This register is implementation assurance; it is not a proof of the cryptographic design or a product certification.

## Publication boundary

Only public core and native qualification information belongs here. Enterprise ABI, binding, reference application, internal fault-harness and customer release evidence belong in the private repository. The public research and evaluation license remains unchanged; see [License.txt](../License.txt).
