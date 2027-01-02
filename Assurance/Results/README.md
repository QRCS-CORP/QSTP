# Hosted results and retained evidence

The evidence follows a QSTP connection from checking the server certificate to receiving an authenticated record, changing keys and releasing resources. The original native runner, later maintenance jobs and isolated protocol checks used different inputs. Each result below retains its own denominator.

## How to read the results

| Observation | Interpretation |
|---|---|
| 17 successful native invocations | The same 48 ordinary checks ran 17 times. One invocation added ten fault checks. This gives 826 passing observations of 58 distinct checks. |
| Two maintenance jobs marked failed | Both completed the selected suites. A later workflow step misread a footer. [Verification of the original logs](../SourceReview.md#maintenance-verification) confirmed 48 Ubuntu and 46 Windows results. |
| One bounded job marked failed | The solver verified all seven assertions. The workflow expected the wrong capitalization in its final status field. [The original report](#receive-and-endpoint-contracts) preserves both results. |
| Six matched application records | Two separate processes used the same native implementation. Traffic continued on the surviving connection after a key update. |
| Six ownership cases passed | The pool and logger checks used different workloads. Their instrumentation and coverage figures stay separate. |

## Original hosted runs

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

These locations describe the original revision. The [maintenance check](PA02/18115030134.zip) recorded zero remaining dead-store diagnostics in the four affected units after the source changes. The [build log reconciliation](../campaign.json) groups the QSC compiler messages by location and selector.

| Observation | Verified attribution |
|---|---|
| Unused result at `socketbase.c` line 2507 | Fifteen original logs and four later builds record the same location. The four later observations came from preflight, the process pair and the two ownership builds. The dependency disposition stays with QSC. |
| McEliece selector redefinition | Each of eight builds supplied its selector on the command line. Four pinned wrappers per build defined that name locally. This accounts for all 32 messages across 16 distinct files. The build records establish the repeated name only. |

## Platform records

The [platform log excerpts](platform.json) identify each job, dependency checkout and terminal result. [Build 51724616902](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616902) passed the native CTest target on Linux, Windows and macOS. The [December 25 CodeQL run](https://github.com/QRCS-CORP/QSTP/actions/runs/51724616880) and [December 27 scheduled run](https://github.com/QRCS-CORP/QSTP/actions/runs/52048632223) each uploaded three analyses. Upload success establishes execution only. The [per-job records](platform.json) reconcile all ten workflow annotations against the two run summaries and the six job logs. All six CodeQL 2.27.7 jobs used full databases after the overlay option was unavailable. The two Windows notices concern the action runtime. The two macOS notices concern possible queue delays on arm64 runners. These are infrastructure observations. Each job log records a SARIF export followed by a successful upload. Neither run lists a downloadable Actions artifact. The separate GitHub Code Scanning review remains unverified. Product result counts are unknown.

On 30 December the public repository listed 76 workflow runs, including 41 CodeQL runs. The review matched the byte length and SHA-256 of all 27 available Actions archives from 11 runs to the published copies. The [register](../campaign.json) identifies the six branch heads checked. None of the available archives supplied a matching SR-12 product assessment.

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

### Listener and file evidence

The [register](../campaign.json) identifies the log member and SHA-256 for 17 original and two maintenance invocations. Each contains one PASS for 01.04.006, 01.04.007 and 02.01.020. The two test files match across all six run revisions. Of the 17 original invocations, seven used address and undefined behavior sanitizers, one used thread instrumentation and one used undefined behavior and bounds instrumentation. All 19 logs explicitly skipped both offline PKI groups.

| Recorded outcome | Scope |
|---|---|
| [01.04.006 and 01.04.007](../../Source/Tests/transport_test.c#L875-L931) | The listener paused and resumed. One binary exchange and eight sequential reconnects completed. After teardown, the test started a fresh listener and recorded the incomplete-payload close as 01.04.006 within the larger lifecycle. The two named results share that execution. No concurrent service or session restoration claim follows. |
| [02.01.020](../../Source/Tests/provisioning_test.c#L256-L296) | Eight successful fixture writes were prerequisites. The check compared two certificate-sized reads across refused issuance. The writes add no individual verdicts. Persistent rollback and crash recovery remain unverified. |

The [signer mapping](../SourceReview.md#signer-results-by-property) covers separate historical file outcomes. The [operating boundary](../../README.md) assigns credential replacement and storage to the operator. The native file comparisons give no assurance about deployment storage policy.

## Formal analysis

The exchange model asks whether a session can complete and whether the modeled events obey the stated relationships. A witness is one possible sequence of events. A universal statement must hold across all traces allowed by the model. The channel model considers one direction at a time. For each obligation the solver found a possible starting state, then found no state satisfying those premises and violating the proposed conclusion.

[Public run 52669606159](https://github.com/QRCS-CORP/QSTP/actions/runs/52669606159/job/162997389169) executed one model-only job on Ubuntu 24.04. The [predeclared scope](https://github.com/QRCS-CORP/QSTP/blob/d3304d817cb0a9520df510746800ae174518f347/Assurance/campaign.json) and [workflow](https://github.com/QRCS-CORP/QSTP/blob/d3304d817cb0a9520df510746800ae174518f347/.github/workflows/qstp-pa02-formal.yml) identify the pinned inputs, criteria and budget. The [original artifact](PA02/18205943966.zip) matches GitHub’s SHA-256 and size. Its ten member digests and both published models were verified. The job executed no native or dependency tests.

| Evidence | Observed result | Acceptance boundary |
|---|---|---|
| [Key exchange](../Formal/QSTP_KEX.spthy) | Tamarin 1.12.0 and Maude 3.5.1 verified 15 universal statements and three trace witnesses. | Ideal signatures, fresh encapsulated secret, prevalidated credentials and symbolic output lanes. Acknowledgement checks a public digest. Confirmation requires a later authenticated server record. |
| [Channel state](../Formal/QSTP_State.smt2) | Z3 4.8.12 returned SAT for the premises and UNSAT for the negated conclusion in each of ten blocks. | Conditional single-direction transitions, complementary slots, serialized ratchets and forward-only epoch induction. Actual erasure and one-way evolution are assumptions. |

The [campaign register](../campaign.json) links each of 17 applicable FP rows to its checked statements, witnesses, source contracts and limitations. Sixteen rows use the key-exchange theory. FP-15 uses the state model. Four rows draw on both. The three original exclusions remain. Counts refer to distinct statements and obligations. No compiled-code equivalence, physical erasure, post-compromise recovery or new runtime coverage is asserted.

## Receive and endpoint contracts

The client opened connections A and B and sent a distinct marker on each. The server returned the replies in reverse order. A changed traffic keys and continued. B cancelled its update before sending bytes. The logs agreed on three pairs of application records. The two roles provide independent observations of the same six records.

The bounded checker addressed a different question. With a continuous receive history, a successful ordinary record must use the next sequence number. The model also checked that a full counter permits no further successful advance.

[Run 52673744393](https://github.com/QRCS-CORP/QSTP/actions/runs/52673744393) used the [predeclared criteria](https://github.com/QRCS-CORP/QSTP/blob/61837e7e3baad1779aaa707c1323693a1bd6ae9d/Assurance/campaign.json) and [workflow](https://github.com/QRCS-CORP/QSTP/blob/61837e7e3baad1779aaa707c1323693a1bd6ae9d/.github/workflows/qstp-pa02-contracts.yml) on Ubuntu 24.04 x86-64. The native and original test trees match revision [3f1f2cb](https://github.com/QRCS-CORP/QSTP/tree/3f1f2cbe0c88e0c00e27ecb1c3abd589b7b62079). The endpoint build used profile 03 and QSC [1a84e4d](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b). Neither job selected an earlier suite or frozen command.

| Property | Verified observation | Limit |
|---|---|---|
| AT-04 | Three header assertions cover the four expected handshake positions. The data assertions require the next receive ordinal on success. | The caller supplies the expected position. No complete wire dispatch or runtime rejection verdict. |
| AT-05 | A successful ordinary data ordinal exceeds every earlier ordinal in a continuous receive prefix. The maximum prefix permits no further success. | No live replay, state restoration or restart verdict. |
| AT-07 | The two channels exchanged distinct markers with replies in reverse order. A continued after B retired. | One owner per endpoint. No worker stress or cross-delivery rejection verdict. |
| AT-08 | A updated at ordinal four. B cancelled before transfer, with unchanged send ordinal three, cleared session flag and peer EOF. | No partial-progress, simultaneous update or recovery verdict. |
| AT-15 | Independent logs match all six application records, including traffic after the update. Each endpoint authenticated the other’s close. | Same implementation. The independent layout check uses the observed timestamp. No full handshake vector or second implementation. |

**[Bounded job 163010940833](https://github.com/QRCS-CORP/QSTP/actions/runs/52673744393/job/163010940833) failed during report processing.** CBMC 6.6.0 returned zero and wrote `VERIFICATION SUCCESSFUL` in the [original archive](PA02/18208369663.zip). Its terminal field is lowercase `success`. The workflow reader expected uppercase `SUCCESS`, the spelling used by each of the seven individual assertions. The [archive reader](../Tests/Contracts/verify.py) checks both spellings in their respective fields, seven distinct IDs, the exact names and empty standard error. The failed workflow conclusion remains part of the record. No solver rerun occurred.

The [adapter](../Tests/Contracts/QSTP_Ordinal.c) includes the unmodified bodies of `qstp_header_validate` and `qstp_decrypt_packet` from the recorded source. The proof assumes valid objects, admitted time, a successful abstract transform and a continuous receive counter. It checks the seven specified postconditions in a 64-bit model with unwind bound 22 and unwinding assertions. Standard checks were disabled. The evidence covers those receive contracts only. It grants no general memory-safety or cryptographic verdict.

**[Endpoint job 163010940364](https://github.com/QRCS-CORP/QSTP/actions/runs/52673744393/job/163010940364) passed.** The [original archive](PA02/18209740221.zip) contains separate logs for processes 4093 and 4092. Both completed two exchanges before data transfer. Each checked the production file logger through nested acquisition, one append and final release. All 190 compilation commands include ASan and UBSan. Both processes exited zero with leak detection enabled and no sanitizer report. One QSC build warning repeats the previously recorded unused result at `socketbase.c` line 2507.

| GCC 13.3.0 gcov observation | Lines covered | Branches taken | Functions entered |
|---|---:|---:|---:|
| Production logger | 89/135 | 31/82 | 10/15 |
| All eight units, including logger | 995/3,569 (27.9%) | 381/3,004 (12.7%) | 67/220 (30.5%) |

These counters measure only the isolated exchange. The earlier LCOV observation used a different build, revision and source set. Neither observation reaches both targets. No counters were combined. The image digest identifies a debug build with instrumentation. Its duration provides no product timing evidence.

## Resource ownership

[Run 52676681882](https://github.com/QRCS-CORP/QSTP/actions/runs/52676681882) completed both public jobs on their first attempts. The [predeclared observations](https://github.com/QRCS-CORP/QSTP/blob/2e178c4320a21145ca9b6497682b3cb1161624f5/Assurance/campaign.json) and [workflow](https://github.com/QRCS-CORP/QSTP/blob/2e178c4320a21145ca9b6497682b3cb1161624f5/.github/workflows/pa02-ownership.yml) use the same native tree and QSC revision as the process pair. Each job compiled 181 QSC units, eight production units and one driver with GCC 13.3.0 on Ubuntu 24.04 x86-64. The [register](../campaign.json) retains executable digests and separate coverage counts. GitHub sizes, ZIP integrity, SHA-256 and all 35 member digests matched.

| Job and retained evidence | Observation | Limit |
|---|---|---|
| [Pool](https://github.com/QRCS-CORP/QSTP/actions/runs/52676681882/job/163020585288) · [18209537452.zip](PA02/18209537452.zip) | Five passes with ASan, UBSan and leak detection. No sanitizer report. | Four test-only link substitutions select resource outcomes. The TCP peers send no application data. |
| [Shared logger](https://github.com/QRCS-CORP/QSTP/actions/runs/52676681882/job/163020585038) · [18210760232.zip](PA02/18210760232.zip) | Four owners held overlapping production file references. Each marker appeared once. All four slots became available and the logger deactivated. TSan reported no diagnostic. | One process with four joined workers and no live traffic. |

### Failure ledger

| Contract | State and cleanup observed |
|---|---|
| OWN-01A, OWN-01B, OWN-01C | Unavailable mutex, state storage and reservation map each left the pool unpublished. A subsequent full initialization succeeded. |
| OWN-02 | All 100 slots were reserved. A further reservation returned no slot. One interior slot was released and reacquired with zero counters and no socket. Disposal released the pool. |
| OWN-03 | One receiver allocation and one worker launch were declined. Each admitted peer received one corresponding terminal callback before slot release. Policy refusal added no callback. The three local peers observed EOF and the listener relinquished the pool. |
| 01.04.002–007 | The [retained transport cases](../SourceReview.md#maintenance-verification) check empty published payloads on failed reads, no partial callback at close, join, teardown and a fresh listener. The earlier zero-progress cancellation remains in the process-pair record. |
| 01.03.020–029 | The [original ten failures](Hosted/17866072537.zip) comprise six checks for cleared outputs, one for prior-file preservation and three for status propagation. |

These results support scoped fault handling. The 100 reservations measure a fixed in-memory pool. They give no estimate of concurrent service throughput. A listener restart starts new connections and supplies no evidence of durable session restoration. The original fault, listener and endpoint cases were reused by reference.

### Coverage decisions

| Independent capture | Lines | Branches taken | Functions | Additional lines and branches needed at fixed denominators |
|---|---:|---:|---:|---:|
| Original LCOV | 2,043/3,406 | 1,083/2,858 | 135/205 | 1,193 and 1,490 |
| Process pair | 995/3,569 | 381/3,004 | 67/220 | 2,396 and 2,323 |
| Pool | 362/3,569 | 168/3,004 | 32/220 | 3,029 and 2,536 |
| Shared logger | 202/3,526 | 75/2,940 | 20/220 | 3,148 and 2,571 |

The pool job measured 121/121 lines, 71/106 branches and 11/11 functions in `connections.c`. The shared job measured 84/135 lines, 31/82 branches and 9/15 functions in `logger.c`. The table keeps the source, linkage and instrumentation differences visible. Even matching denominators do not establish equivalent builds. No counts were combined or excluded. The shortfalls apply only to the recorded denominators.

## Conclusion

The native runs support credential handling, transport and the tested failure responses. The process pair supplies evidence of distinct connection state and traffic after a key change. The model checks add evidence for specific exchange and ordering properties. The [acceptance decision](../README.md#qualification-decision) preserves the original failures, incomplete coverage and open CodeQL and SR-12 dispositions.

The 27 retained ZIP files comprise 18 original job archives, three maintenance archives, one [preparation record](PA02/18117221381.zip), one formal job, two contract jobs and two ownership jobs. The preparation record reports zero product verdicts.

## Verification

From the repository root with Git line endings preserved, run `sha256sum -c Assurance/SHA256SUMS.txt`. The manifest excludes itself. For an individual job, match the recorded artifact ID, archive length and digest, then inspect its environment and test or analyzer output. The three nonverbose native jobs retain the named results in `build/Testing/Temporary/LastTest.log`. The remaining native jobs use `ctest.log` or `native.log`. Original GitHub expiry dates apply only to the hosted copies. The repository retains all 18 original archives.

For the two contract archives, use `python3 -B Assurance/Tests/Contracts/verify.py` from the repository root with Python 3.9 or later. The reader checks archive identity, all 27 member hashes, input hashes, proof results, endpoint correspondence and coverage totals. It reads saved files only. The campaign register records the original GitHub conclusions and the separate evidence decisions. For the two ownership archives, check the GitHub size and SHA-256 recorded in `acceptance_review.ownership_review.jobs`, then verify the member manifest in each archive. Compare `outcome.log` against the named cases and `markers.log` against the four expected owners. All 27 ZIP archives remain under `Assurance/Results`.
