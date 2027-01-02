# QSTP implementation assurance

**Engineering review closed on 30 December 2026. Full qualification remains blocked at PA-02.**

## Scoped engineering acceptance

The Quantum Secure Tunneling Protocol (QSTP) establishes an encrypted channel to an enrolled server. The client starts with a trusted root and the expected server certificate. It verifies the server's signature on a temporary key and uses that key to establish a shared secret. Each side derives separate keys for the two directions. The application identifies and authorizes the client.

The [final handshake message](../README.md#key-exchange) acknowledges the exchange. The first valid protected record in a direction confirms that its sender has the corresponding traffic key. This distinction matters when an application waits for a server response before authorizing work.

### What the tests showed

| Question | Procedure and outcome |
|---|---|
| Could traffic on one connection be distinguished from another? | Two Linux processes exchanged different markers over two connections. They returned replies in reverse order. The [logs agreed on six records](Results/README.md#receive-and-endpoint-contracts). One connection continued after the other stopped. |
| Did the receiver advance in order? | The [bounded receive check](Results/README.md#receive-and-endpoint-contracts) verified three handshake assertions and four data assertions. The workflow reader failed after the solver reported success. |
| Could the server recover resources? | The [ownership tests](Results/README.md#resource-ownership) forced setup and worker failures, filled the connection pool and reused a released slot. Four simultaneous owners wrote one marker each to the production log. All six cases passed. |
| Which evidence describes the protocol model? | The [formal results](Results/README.md#formal-analysis) cover the initial exchange and selected channel transitions. The checks depend on the stated assumptions about credentials, state and cryptographic operations. |

The QRCS project owner accepted the native implementation within the [retained evidence](Results/README.md) and [six engineering dispositions](SourceReview.md#findings-and-disposition). The internal, AI-assisted review preserved the compatibility decision for profile `0x04`. The [manifest](MANIFEST.json) records the decision under QRCS-PSAAS 1.1, section 7.

**CodeQL review remains open. SR-12 is deferred.** The owner granted no broader security approval, risk waiver, certification or release approval. Testing remains deferred. No further execution is scheduled under this decision.

## Retained evidence

The original runner passed **17 of 17 invocations across seven profile labels**. Each invocation ran the native credential, transport and provisioning suites. One also exercised ten injected failures. The optional external authorization suites have separate historical evidence. The five assurance runs produced 18 original GitHub Actions archives, including a separate Clang analysis. All 18 match the GitHub artifact sizes and SHA-256 digests and passed ZIP integrity checks. The [results](Results/README.md) link those archives and distinguish native tests, static analysis and earlier platform qualification.

The [public native directory](../Source/QSTP/) contains **eight C files and twelve headers**. The [maintenance check](SourceReview.md#maintenance-verification) covers [revision 8c5b8f2](https://github.com/QRCS-CORP/QSTP/tree/8c5b8f22575f11c081829a22d08b344fec7ddaba) on Ubuntu and Windows. Both platforms passed their three selected suites, with 48 and 46 named results respectively. A follow-up job verified both original logs and completed the four-file Clang check. Build flags and disposable test transformations are recorded separately.

| Record | Scope |
|---|---|
| [Source and design review](SourceReview.md) | Changes, correspondence with the design, profile selection, API and documentation findings |
| [Cryptographic profiles](profiles.json) | Per-ID status, compiler selectors, exact protocol strings and job or archive references |
| [File and function review](source-inventory.json) | Original inventory and 57 current functional review groups across all 20 production files |
| [Key exchange](Formal/QSTP_KEX.spthy) · [Channel state](Formal/QSTP_State.smt2) · [Proof archive](Results/PA02/18205943966.zip) | [Public proof results](Results/README.md#formal-analysis) and the limits of each model |
| [Receive and endpoint results](Results/README.md#receive-and-endpoint-contracts) · [Archive reader](Tests/Contracts/verify.py) | Seven checked receive assertions and six matched application records across two live connections |
| [Resource ownership results](Results/README.md#resource-ownership) | Three pool setup failures, reservation capacity, worker creation and four concurrent file logger owners |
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
| Native behavior | The original 58 distinct checks produced 826 passing observations, including ten fault cases. The maintenance logs add 94 observations of 48 distinct checks across two platforms. | The hosted builds skipped offline PKI. Two [earlier fixture logs](Results/README.md#public-fixture-results) add 33 historical case IDs. The public smoke target substitutes the test logger. |
| Instrumentation | All nine [instrumented native builds](Results/README.md#listener-and-file-evidence) recorded the selected listener and file checks. The process pair and ownership jobs retain separate results. The production logger has a four-owner TSan observation. | Four McEliece sanitizer builds used longer deadlines in disposable copies. Scope follows the logged configuration. |
| Coverage | The original seven-unit capture reached 60.0% lines and 37.9% branches. Three separate eight-unit observations include the production logger. See the [four measurements](Results/README.md#coverage-decisions). | Targets of 95% of lines and 90% of branches remain unmet. No alternative threshold or exclusion was applied. |
| Static analysis | Clang completed seven units with 15 dead-store warnings. Two three-platform CodeQL runs uploaded results. | The maintenance check found no remaining dead stores in the four affected units. CodeQL findings still require disposition. |
| Platforms | One native smoke target passed on each of Linux, macOS and Windows. | Separate public processes exchanged authenticated data on Linux x86-64 using the same profile 03 implementation. |
| Dependency evidence | Fifteen named QSC subjects were compared with their component source revisions. | Selected files match for 13 subjects. Profile 03 has [scoped ML-KEM-1024 functional evidence](SourceReview.md#dependency-decision). ML-DSA retains scalar source correspondence. McEliece has integration evidence only. |
| Formal evidence | Tamarin verified 15 universal statements and three reachability witnesses. Z3 checked ten state obligations. | All 17 applicable objectives have scoped model evidence. FP-15 relies on conditional epoch reasoning. No compiled-code or primitive assurance follows. |

## Qualification decision

The [25 December review](EngineeringReview.md) covers distribution and documentation. The [campaign register](campaign.json) retains the separate technical qualification decision. **Of 70 properties, 66 have scoped acceptance, three are inapplicable and one remains pending.** FP-03, FP-10 and FP-12 retain their recorded exclusions. All 17 applicable formal objectives retain their model-specific limits. SR-12 still requires accepted product timing and optimized-binary evidence.

**None of the three frozen jobs is eligible for dispatch.** Earlier Linux results cover every selected case and signer combination. All five shared and 56 signer-specific observations have [functional correspondence](SourceReview.md#historical-functional-correspondence). The contract checks used separate inputs. Closure used the retained records without repeating any suite, shared control or formal job.

The [profile inventory](SourceReview.md#profile-inventory) identifies three standard builds, four alternate builds measured in temporary copies, five unverified alternatives and two identifiers rejected by the pinned QSC revision. The standard default is **0x03**. The earlier AP08B matrix shares four identifiers and retains thirteen historical entries outside the current table.

The [engineering dispositions](SourceReview.md#findings-and-disposition) record the compatibility decision for ID 0x04 and the corrected [exchange](../README.md#key-exchange) and [build instructions](../README.md#compilation).

Six scoped decisions cover the design review, dependency reliance, formal objectives, bounded receive checks, process interoperability and fault handling. [Run 52673744393](https://github.com/QRCS-CORP/QSTP/actions/runs/52673744393) ended in failure because the proof report reader expected a different case for the final status. The original report verifies all seven assertions. The endpoint job passed.

[Public run 52676681882](https://github.com/QRCS-CORP/QSTP/actions/runs/52676681882) passed all six ownership cases on the first attempt. The [failure ledger](Results/README.md#resource-ownership) ties those setup outcomes to the original transport and resource checks. Counts for the earlier suites remain unchanged.

**Nine gates remain blocked.** The [register](campaign.json) retains the original closure criteria and limits of each decision. The three frozen jobs remain ineligible.

| Gate | Evidence still needed |
|---|---|
| Source | Broader security signoff for the reviewed source and affected configurations, including SR-12. |
| Diagnostics | Reviewed product dispositions for the two CodeQL runs. All ten workflow annotations have been reconciled. [Six SARIF exports](Results/README.md#platform-records) are confirmed. Product result counts remain unknown. |
| Records | Remaining runtime ordering, replay, output handling and restart decisions. |
| Lifecycle | Live worker concurrency, interrupted updates, recovery and persistent credential policy. |
| Instrumentation | Applicable offline PKI and remaining lifecycle evidence at the claimed configurations. |
| Coverage | 95% line and 90% branch coverage under the stated feasibility criteria. No capture reaches either target. |
| Parser qualification | Accepted protocol-specific campaign record or an authorized applicability determination. |
| Timing | SR-12 requires an accepted product timing record for the measured configuration. |
| Optimized binary | SR-12 requires the corresponding optimized-image assessment. The shared control also lacks an identified solver backend. |

## Conclusion

The evidence supports the observed behavior of the measured builds when a connection opens, changes keys, encounters selected failures and closes. The [maintenance results](SourceReview.md#maintenance-verification) support the specific source and configuration changes reviewed. Neither the 100-slot capacity check nor the two local processes establish production throughput or independent implementation compatibility.

Six of fifteen qualification gates have scoped support. The nine remaining gates above limit broader claims. The [frozen plan](campaign.json) and all original execution verdicts remain in force.

## Evidence integrity

The [historical log register](Results/historical.json) preserves the recovered AP08 and AP09 outcomes under their own baselines. The [verification procedure](Results/README.md#verification) checks the current publication without a new product run.

[Public distribution license](../License.txt)
