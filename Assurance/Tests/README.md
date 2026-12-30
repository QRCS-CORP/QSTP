# Public test inventory

The [CMake project](../../CMakeLists.txt) builds one public runner. The [main entry point](../../Source/Tests/qstptest.c) executes three suites by default. A complete six-file fixture set enables external provisioning and the fourth suite. The [hosted execution register](../Results/hosted.json) lists individual check names and their observed counts.

| Source | Cases in the public execution record |
|---|---|
| [error_test.c](../../Source/Tests/error_test.c) | 01.03.001–019 and 030–031 cover credentials, serialization, error reporting and legacy status mapping. Fault-enabled builds also select 01.03.020–029 for entropy, signing and file operations. |
| [transport_test.c](../../Source/Tests/transport_test.c) | 01.04.001–007 cover fragmented records, size limits, partial headers and bodies, EOF, closure and listener reuse. |
| [provisioning_test.c](../../Source/Tests/provisioning_test.c) | 02.01.001–020 cover native root and server key correspondence, field consistency and issuance. Hosted runs skipped external provisioning. [R03](../Results/README.md#public-fixture-results) retains 02.01.021–024. |
| [pki_test.c](../../Source/Tests/pki_test.c) | R03 retains 02.02.001–029 with each external signer. No current hosted result is counted. |
| [test_logger.c](../../Source/Tests/test_logger.c) | Test substitute for the file logger. |
| [qstptest.h](../../Source/Tests/qstptest.h) | Shared declarations for the runner. |

The reports count each three-part ID once per invocation, excluding 01.03.999, 01.04.999, 02.01.999, 02.02.999 and 99.01.999. The ten fault checks belong to a single instrumented invocation. Suites, cases, CTest targets and workflow jobs are distinct units.

## Isolated contract evidence

[Run 52673744393](https://github.com/QRCS-CORP/QSTP/actions/runs/52673744393) used the [frozen workflow](https://github.com/QRCS-CORP/QSTP/blob/61837e7e3baad1779aaa707c1323693a1bd6ae9d/.github/workflows/qstp-pa02-contracts.yml) on a separate public branch. The [results](../Results/README.md#receive-and-endpoint-contracts) distinguish the hosted job conclusions from the assertion statuses. Use the [archive reader](Contracts/verify.py) to check the retained evidence without dispatching a job.

| Evidence | Inputs | Counting rule |
|---|---|---|
| AT-04 and AT-05 | [Source extraction](Contracts/extract.py) and [receive contracts](Contracts/QSTP_Ordinal.c) | One bounded check with three handshake and four ordinary data assertions. No packet execution. |
| AT-07, AT-08, AT-15 and SR-04 | [Peer](Contracts/peer.c), [controller](Contracts/peers.py) and [isolated build](Contracts/CMakeLists.txt) | One native exchange with two processes. Six paired data records and six phase outcomes per process. No additional numbered suite IDs. |

## Ownership observations

The isolated [build](Ownership/CMakeLists.txt) uses the production logger in both jobs. The [single-owner driver](Ownership/ownership.c) covers OWN-01A through OWN-03. Only that target uses GNU link substitutions for the selected mutex, allocation and launch outcomes. The [shared driver](Ownership/staff.c) runs OWN-04 under TSan. Each worker owns a distinct reservation and a reference to the same temporary file. See [results and original archives](../Results/README.md#resource-ownership).

The six case IDs are separate from the earlier numbered suites. The held selectors and earlier test sources remain unchanged.

## Reproduction inputs

Use the recorded run revision, QSC pin and job flags from the [results](../Results/README.md). The five public workflow definitions cover [sanitizers and coverage](../../.github/workflows/assurance-native.yml), [thread instrumentation and Clang](../../.github/workflows/assurance-concurrency-analysis.yml), [fault and native regression](../../.github/workflows/assurance-fault-adversarial.yml), [classes 1 and 3](../../.github/workflows/assurance-native-profiles.yml) and [alternate McEliece profiles](../../.github/workflows/assurance-mldsa-mceliece.yml).

The optional CMake fixture families each take six absolute paths in runner order. They identify a disposable signer certificate, trust anchor, matching signing key, nonmatching key, native root and corresponding authorization proof. Fixture material stays outside the publication. The default CI job supplies no fixture paths.
