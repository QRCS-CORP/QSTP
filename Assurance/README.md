# QSTP implementation assurance

**Public native implementation · 29 December 2026 · Verified results published · Full qualification open**

The public QSTP harness originally passed its selected native suites in **17 of 17 invocations across seven profile labels**. The five assurance runs produced 18 original GitHub Actions archives, including a separate Clang analysis. All 18 match the GitHub artifact sizes and SHA-256 digests and passed ZIP integrity checks. The [results](Results/README.md) link those archives and distinguish native tests, static analysis and earlier platform qualification.

The [public native directory](../Source/QSTP/) contains **eight C files and twelve headers**. The [maintenance check](SourceReview.md#maintenance-verification) covers [revision 8c5b8f2](https://github.com/QRCS-CORP/QSTP/tree/8c5b8f22575f11c081829a22d08b344fec7ddaba) on Ubuntu and Windows. Both platforms passed their three selected suites, with 48 and 46 named results respectively. A follow-up job verified both original logs and completed the four-file Clang check. Build flags and disposable test transformations are recorded separately.

| Record | Scope |
|---|---|
| [Source and design review](SourceReview.md) | Changes, correspondence with the design, profile selection, API and documentation findings |
| [Cryptographic profiles](profiles.json) | Per-ID status, compiler selectors, exact protocol strings and job or archive references |
| [Original file and function inventory](source-inventory.json) | Git object IDs, SHA-256 values, definitions, declarations and direct test calls |
| [Test inventory](Tests/README.md) | Case IDs, suite selection, fixture requirements and workflow sources |
| [Hosted results](Results/README.md) · [Execution register](Results/hosted.json) | Platform, profile, flags, job IDs, counts, coverage, diagnostics and archive paths |
| [Dependency mapping](dependencies.json) | Pinned QSC inputs, upstream component revisions and shared hosted capabilities |
| [Engineering review](EngineeringReview.md) · [Platform records](Results/platform.json) | Existing Linux, macOS and Windows build and analysis evidence |
| [Manifest](MANIFEST.json) · [Campaign register](campaign.json) | Baselines, all 70 QRCS-PSAAS property dispositions and acceptance gates |
| [Integrity manifest](SHA256SUMS.txt) | SHA-256 digests of the retained package |

## Scope and design

The [original comparison revision](https://github.com/QRCS-CORP/QSTP/tree/dc32e5a6fbbfb70011f2aa42282f947871312be8) uses [QSC 1a84e4d](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b). Each hosted execution retains its own original revision. The public source comparison covers the native library and headers, the regression harness, build definitions and evidence-producing workflows. This review combines source and interface inspection, design correspondence, existing log analysis and artifact verification. The two maintenance invocations are counted separately from the earlier evidence.

The trust model starts with a provisioned root and the expected server certificate. Server authentication depends on trusted enrollment, protected signing material, current credential policy, working entropy and compatible compiled profiles. The application controls client identity and authorization. Record processing depends on directional state, sequence numbers and local time. The design separates network handling from credential administration and host storage. Independent endpoint identity, endpoint compromise, service capacity and recovery each require their own evidence.

The [technical specification](https://qrcscorp.ca/documents/specification/qstp_specification.pdf) and [formal analysis](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) describe the signed ephemeral exchange, transcript-bound session derivation and authenticated transport. The final digest acknowledges the transcript. The first authenticated inbound record confirms possession of the corresponding traffic key. The paper’s conditional arguments and their assumptions are recorded separately from executable proof results.

## Evidence assessment

| Discipline | Verified observation | Acceptance boundary |
|---|---|---|
| Native behavior | The original 58 distinct checks produced 826 passing instances. The maintenance run repeated 48 distinct checks across two platforms. Ten cases cover selected injected faults. | The hosted builds skipped offline PKI. Two [earlier fixture logs](Results/README.md#public-fixture-results) add 33 historical case IDs. The public smoke target substitutes the test logger. |
| Instrumentation | Seven ASan/UBSan profiles with leak detection and one TSan invocation completed their selected suites. | Four McEliece sanitizer builds used longer deadlines in disposable copies. Scope follows the logged configuration. |
| Coverage | 60.0% of lines, 37.9% of branches and 65.9% of functions across seven measured units. | Targets of 95% of lines and 90% of branches remain unmet. No alternative threshold or exclusion was applied. |
| Static analysis | Clang completed seven units with 15 dead-store warnings. Two three-platform CodeQL runs uploaded results. | The maintenance check found no remaining dead stores in the four affected units. CodeQL findings still require disposition. |
| Platforms | One native smoke target passed on each of Linux, macOS and Windows. | The public loopback record does not establish independent endpoint interoperation. |
| Dependency evidence | Fifteen named QSC subjects were compared with their component source revisions. | Selected files match for 13 subjects. Profile 03 has [scoped ML-KEM-1024 functional evidence](SourceReview.md#dependency-decision). ML-DSA retains scalar source correspondence. McEliece has integration evidence only. |
| Formal evidence | The design manuscript and source correspondence are indexed for the applicable objectives. | No accepted current mechanized proof record with non-vacuity and implementation correspondence was recovered. |

## Qualification decision

The earlier engineering review remains closed within its recorded scope. **Full QRCS-PSAAS 1.1 acceptance is blocked.** The [register](campaign.json) records 44 scoped observations, 23 pending properties and three exclusions. No residual risk has been accepted.

**Do not dispatch the three frozen jobs.** Earlier Linux results cover every selected case and signer combination. Five shared checks have functional correspondence. The other 56 pairs remain tied to their original configuration. No hosted executions were added.

The [profile inventory](SourceReview.md#profile-inventory) identifies three standard builds, four alternate builds measured in temporary copies, five unverified alternatives and two identifiers rejected by the pinned QSC revision. The standard default is **0x03**. The earlier AP08B matrix shares four identifiers and retains thirteen historical entries outside the current table.

The [engineering dispositions](SourceReview.md#findings-and-disposition) record the compatibility decision for ID 0x04 and the corrected [exchange](../README.md#key-exchange) and [build instructions](../README.md#compilation). The source security review, remaining lifecycle and fault evidence, coverage, analyzer dispositions, protocol-specific fuzzing, bounded verification, timing, binary analysis, formal evidence, interoperation and the applicability of earlier external signing results remain open. Shared tool controls carry no QSTP product credit.

The [historical log register](Results/historical.json) preserves the recovered AP08 and AP09 outcomes under their own baselines. The [verification procedure](Results/README.md#verification) checks the current publication without a new product run.

[Public distribution license](../License.txt)
