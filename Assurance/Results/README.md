# Hosted results and retained evidence

**Five public assurance runs produced 18 successful jobs.** Seventeen jobs ran the native smoke target. One job analyzed the seven implementation units linked by that target. The [execution register](hosted.json) maps each job to its observed profile, compiler, build flags where applicable, verdict set, digest and [original archive](Hosted/). Each archive filename is its GitHub artifact ID.

| Public run | Jobs | Result and scope |
|---|---:|---|
| [51724099012](https://github.com/QRCS-CORP/QSTP/actions/runs/51724099012) | 2 | Default profile, one ASan/UBSan run with leak detection and one GCC coverage capture. Both passed three native suites. |
| [51724709643](https://github.com/QRCS-CORP/QSTP/actions/runs/51724709643) | 2 | The TSan job passed three suites. Clang completed seven units and emitted 15 warnings. |
| [51832000600](https://github.com/QRCS-CORP/QSTP/actions/runs/51832000600) | 2 | The Clang instrumented native job passed the ordinary 48 checks. The GCC fault job passed those checks and ten additional checks. |
| [51834861910](https://github.com/QRCS-CORP/QSTP/actions/runs/51834861910) | 4 | Dilithium/Kyber classes 1 and 3, each in native and sanitizer configurations. |
| [51848603603](https://github.com/QRCS-CORP/QSTP/actions/runs/51848603603) | 8 | Four alternate Dilithium/McEliece profiles, each in native and sanitizer configurations. |

All 17 native invocations passed three selected suites and skipped offline PKI provisioning and authorization. The 48 recurring checks and ten fault-only checks yield **58 unique leaf IDs** and **826 observed passing instances**. Four summary IDs per invocation are excluded. The [test inventory](../Tests/README.md) explains the counting rules. The ordinary platform CI jobs and earlier archive cohorts have their own counts.

## Profiles and execution conditions

| Signature and KEM label | Native target invocations | Qualification boundary |
|---|---:|---|
| Dilithium S5 and Kyber S5 | 5 | Default configuration, including fault, coverage and thread instrumentation |
| Dilithium S1 and Kyber S1 | 2 | Matched class selection |
| Dilithium S3 and Kyber S3 | 2 | Matched class selection |
| Dilithium S3 and McEliece S3 | 2 | Disposable alternate build |
| Dilithium S5 and McEliece S5 | 2 | Disposable alternate build |
| Dilithium S5 and McEliece S6 | 2 | Disposable alternate build |
| Dilithium S5 and McEliece S7 | 2 | Disposable alternate build |

The native McEliece copies used the 30,000 ms exchange timeout and 180,000 ms lifecycle test deadline. The sanitizer copies used 180,000 ms and 1,200,000 ms respectively. These instrumented results apply to the extended deadlines. [The workflow](../../.github/workflows/assurance-mldsa-mceliece.yml) records the transformations. Four original and derived hashes per job identify the two input files. The checked-in header still selects Dilithium/Kyber.

## Coverage

[LCOV archive 17824276897](Hosted/17824276897.zip) contains `evidence/qstp.info`. The table uses its file-level counters. Percentages use the sum of the covered counts divided by the sum of the measured counts. No exclusions were applied after collection.

| Implementation | Lines | Branches | Functions |
|---|---:|---:|---:|
| client.c | 122/325 | 43/190 | 5/10 |
| connections.c | 71/121 | 25/72 | 6/11 |
| kex.c | 364/408 | 152/280 | 22/24 |
| pki.c | 6/433 | 7/439 | 1/24 |
| qstp.c | 1,187/1,634 | 717/1,511 | 79/105 |
| root.c | 36/106 | 20/110 | 4/8 |
| server.c | 257/379 | 119/256 | 18/23 |
| **Total** | **2,043/3,406 (60.0%)** | **1,083/2,858 (37.9%)** | **135/205 (65.9%)** |

The 95% line and 90% branch targets remain unmet. This is one default-profile observation. Other profiles lack mergeable counters here. The production logger is outside this denominator. The small PKI count reflects a native-only run.

## Diagnostics

[Clang 18.1.3 output](Hosted/17824956400.zip) records 15 `deadcode.DeadStores` diagnostics. Source inspection groups them as follows.

| Location at the reviewed revision | Interpretation |
|---|---|
| kex.c 458–460, qstp.c 280–281 and 863, server.c 738 and 866 | Eight local initializations are superseded before use on the analyzed paths. |
| qstp.c 1367 | The platform flag default is overwritten in the selected POSIX branch. Other configurations use a conditional path. |
| qstp.c 2037 and 2285 | Two cursor advances precede optional external-root fields. Their use depends on the build. |
| qstp.c 2553, 2770 and 3297 | Three final cursor updates have no further consumer in the selected code. |
| root.c 272 | The debug helper assigns its initial result again in each compile-time branch. |

These are source-maintenance observations. No initializer was removed or warning suppressed. QSC build logs also record 15 unused-result warning instances in `socketbase.c` and 32 repeated macro-definition warning instances across the McEliece configurations. Those counts describe repeated compiler output. Dependency disposition stays with QSC.

## Platform records

The [platform log excerpts](platform.json) identify each job, dependency checkout and terminal result. [Build 51724616902](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616902) passed the native CTest target on Linux, Windows and macOS. The [December 25 CodeQL run](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616880) and [December 27 scheduled run](https://github.com/QRCS-CORP/QSTP/actions/runs/52048632223) each uploaded three analyses. Upload success establishes execution only. A reviewed findings disposition is outstanding.

## Historical evidence

The [December 7 CI table](CI-20261207.csv) and [CTest excerpts](CI-20261207-CTEST.txt) identify an earlier QSC revision. The [AP08 summary](AP08-REPORTED.csv) now reflects recovered archive logs. The [historical register](historical.json) records archive and member hashes, profile strings, suite counts and exit statuses.

- AP08B recorded 17 native profile runs with 51 selected suite passes.
- AP08C recorded 17 sanitizer profile runs with 51 selected suite passes and 12 additional compiler/ISA runs with 36 selected suite passes.
- AP09 recorded a separate scalar profile 3 smoke run with three selected suite passes. Its baseline manifest confirms both AP08 archive hashes.

All 47 public log members reported exit zero. Twelve of the 20 native source and header hashes in the AP09 public baseline differ from the current comparison by raw bytes. That comparison includes formatting. The archived selector set and dependency identity also differ from what the current evidence establishes. These records remain historical. The full mixed-edition archives stay outside this public distribution.

## Public fixture results

The [historical register](historical.json) separates two Linux x64 cohorts. R02 records 12 public process outcomes across four processor configurations. Each configuration passed the native suite selection and both external signer selections. R03 preserves the individual verdicts for the scalar build under protocol ID 03.

| R03 public log | Selected suites | Distinct passing cases |
|---|---:|---:|
| Native | 3/3 | 48 |
| ML-DSA-87 signer | 4/4 | 81 |
| SLH-DSA-SHAKE-256f signer | 4/4 | 81 |

Each signer log contains the same 48 native cases and 33 additional checks. The original plan assigns five shared checks once and 28 checks to each signer. That accounts for all **61 selected pairs**. Counting the two logs independently would count the five shared cases twice. R03 records suite outcomes without a separate process exit code.

All seven test files match the current tests byte for byte. The [source comparison](../SourceReview.md#historical-functional-correspondence) limits reuse across the changed implementation and dependency. These records contribute no new hosted executions or coverage. The two fixture families use different external signatures with the same native protocol.

## Formal analysis

[Public run 52669606159](https://github.com/QRCS-CORP/QSTP/actions/runs/52669606159/job/162997389169) executed one model-only job on Ubuntu 24.04. The [predeclared scope](https://github.com/QRCS-CORP/QSTP/blob/d3304d817cb0a9520df510746800ae174518f347/Assurance/campaign.json) and [workflow](https://github.com/QRCS-CORP/QSTP/blob/d3304d817cb0a9520df510746800ae174518f347/.github/workflows/qstp-pa02-formal.yml) identify the pinned inputs, criteria and budget. The [original artifact](PA02/18205943966.zip) matches GitHub’s SHA-256 and size. Its ten member digests and both published models were verified. The job executed no native or dependency tests.

| Evidence | Observed result | Acceptance boundary |
|---|---|---|
| [Key exchange](../Formal/QSTP_KEX.spthy) | Tamarin 1.12.0 and Maude 3.5.1 verified 15 universal statements and three trace witnesses. | Ideal signatures, fresh encapsulated secret, prevalidated credentials and symbolic output lanes. Acknowledgement checks a public digest. Confirmation requires a later authenticated server record. |
| [Channel state](../Formal/QSTP_State.smt2) | Z3 4.8.12 returned SAT for the premises and UNSAT for the negated conclusion in each of ten blocks. | Conditional single-direction transitions, complementary slots, serialized ratchets and forward-only epoch induction. Actual erasure and one-way evolution are assumptions. |

The [campaign register](../campaign.json) links each of 17 applicable FP rows to its checked statements, witnesses, source contracts and limitations. Sixteen rows use the key-exchange theory. FP-15 uses the state model. Four rows draw on both. The three original exclusions remain. Counts refer to distinct statements and obligations. No compiled-code equivalence, physical erasure, post-compromise recovery or new runtime coverage is asserted.

## Verification

From the repository root with Git line endings preserved, run `sha256sum -c Assurance/SHA256SUMS.txt`. The manifest excludes itself. For an individual job, match the recorded artifact ID, archive length and digest, then inspect its environment and test or analyzer output. The three nonverbose native jobs retain the named results in `build/Testing/Temporary/LastTest.log`. The remaining native jobs use `ctest.log` or `native.log`. Original GitHub expiry dates apply only to the hosted copies. The repository retains all 18 original archives.
