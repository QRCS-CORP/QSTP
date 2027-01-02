# QSTP native source and design review

**Review date** 30 December 2026 · [Original comparison](https://github.com/QRCS-CORP/QSTP/tree/dc32e5a6fbbfb70011f2aa42282f947871312be8/Source/QSTP) · [File and function inventory](source-inventory.json)

## What the review established

A QSTP client must recognize the server it enrolled, agree on the exchange transcript and accept records in the expected order. The review followed those steps from the [message sequence](../README.md#key-exchange) into the native library, then matched each claim to the available test or model evidence.

Three observations explain the scope of the decision.

- A valid final digest acknowledges the transcript. An authenticated inbound record supplies traffic key confirmation for that direction.
- The [maintenance logs](#maintenance-verification) record 48 passing checks on Ubuntu and 46 on Windows. Only the POSIX suite selects the two file permission checks. The [diagnostic record](Results/README.md#diagnostics) shows that the four changed units no longer produced the 15 original dead-store warnings.
- The [two-process exchange](Results/README.md#receive-and-endpoint-contracts) matched six application records. The bounded receive model verified seven assertions about handshake positions and ordering. It did not execute a live replay test.

The owner closed [six engineering findings](#findings-and-disposition) within this evidence. CodeQL review and the timing and binary evidence for [SR-12](#sr-12-evidence-decision) remain outside that closure.

## Reviewed code and method

The [maintenance source](https://github.com/QRCS-CORP/QSTP/tree/8c5b8f22575f11c081829a22d08b344fec7ddaba/Source/QSTP) changes ten of the 20 C and header files. The original comparison matched the December 11 implementation. See [maintenance verification](#maintenance-verification) for the current inputs. The comparison uses the public Git history, the CMake compilation list and the archived workflow inputs. Build flags and resulting binaries require separate comparison.

The inventory covers eight implementations and twelve headers. A lexical cross-check found definitions for all 153 declared function names. The 222 definition names include internal helpers and conditional code. Public test sources call 58 implementation names directly, including code behind optional fixtures. That count is independent of the 58 distinct test verdicts in [hosted evidence](Results/README.md). Neither count measures runtime function coverage.

## Changes and evidence continuity

| Source event | Effect on this review |
|---|---|
| [December 6 integration](https://github.com/QRCS-CORP/QSTP/commit/2ad921428772ea33609f69809d05f806182b2730) | Reorganized the public distribution around the library and regression harness. Added the PKI and transport interfaces, credential and lifecycle changes. Earlier application builds have different inputs. |
| [December 6 cleanup](https://github.com/QRCS-CORP/QSTP/commit/6b562ea36f0f6dc5c50c6d84eef34a6c4645af54) | Changed native units and removed file notices from seven C implementations. The later maintenance revision restored the seven notices. |
| [December 11 source baseline](https://github.com/QRCS-CORP/QSTP/commit/6b4dffd6ba0bf3dccf8ce0d6b72cdb832dcf637e) | Adapted PKI software signing to QSC Dilithium and SPHINCS+ interfaces and added the alternate selector header. All 20 C and header blobs matched this revision at the original comparison point, before the maintenance changes. |
| [Evidence and distribution changes](https://github.com/QRCS-CORP/QSTP/compare/92126543823e5b5753beb18335bf1cecff3ce340...dc32e5a6fbbfb70011f2aa42282f947871312be8) | The selected test inputs, native C and header files and CMake definition match the five manual run revisions before any disposable profile changes. The removed standalone fault file did not appear in their build commands. The ten public fault checks live in `error_test.c`. |

## Implementation against the design

The [specification](https://qrcscorp.ca/documents/specification/qstp_specification.pdf) was reviewed in its AP08 edition dated 10 December 2026. The [formal analysis](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) supplies a conditional design argument. The [campaign register](campaign.json) identifies the reviewed document snapshots, open claims and evidence assignments. The [formal evidence](Results/README.md#formal-analysis) supports only the checked model statements. Full source security signoff remains open.

| Area | Source contract | Observed evidence and limit |
|---|---|---|
| Provisioning | [root.c](../Source/QSTP/root.c), [root.h](../Source/QSTP/root.h) and [qstp.c](../Source/QSTP/qstp.c) create, issue, serialize and check native credentials. | Native credential checks cover identity fields, signing-key correspondence, file replacement and status propagation. External proof processing has its own entry points. |
| Root policy | [pki.c](../Source/QSTP/pki.c) and [pki.h](../Source/QSTP/pki.h) separate native verification from detached external authorization, policy and signer-provider operations. | The native coverage capture reaches one of 24 PKI functions. The [R03 results](Results/README.md#public-fixture-results) cover earlier offline fixtures. Selected signer paths have scoped functional correspondence under the recorded adapter mapping. |
| Client | [client.c](../Source/QSTP/client.c) and [client.h](../Source/QSTP/client.h) take a provisioned root and expected server certificate. Both address-family entry points validate the pair before connection. | The public listener lifecycle case exercises IPv4. IPv6 support is visible in source. The public case does not establish IPv6 execution. |
| Establishment | [kex.c](../Source/QSTP/kex.c) and [kex.h](../Source/QSTP/kex.h) implement the connect and exchange pairs. The initial digest combines the root and server certificate digests. The signed commitment includes the response header, current digest and ephemeral public key. The ciphertext updates the transcript. | Both sides use cSHAKE-256 with the name `QSTP-1.4-SESSION` and final transcript as customization. The final response acknowledges that digest. Section 6.5 places directional key confirmation at the first authenticated inbound record. |
| Record processing | [qstp.h](../Source/QSTP/qstp.h) and [qstp.c](../Source/QSTP/qstp.c) define a 21-byte header, exact next-sequence checks, timestamp policy, record limits and RCS processing with the header as associated data. | Fragmentation, oversized header, truncation, EOF and close have direct result IDs. The [bounded receive projections](Results/README.md#receive-and-endpoint-contracts) additionally constrain accepted header fields and ordinal progress within a continuous session. |
| Key update | [client.c](../Source/QSTP/client.c) implements a separate cSHAKE-512 ratchet using the protocol string and ratchet state. | The [process pair](Results/README.md#receive-and-endpoint-contracts) records a synchronized update on one connection and local cancellation before transfer on the other. The analysis conditions earlier-epoch protection on one-way state evolution and erasure. No recovery claim is made for continuing endpoint compromise. |
| Ownership | [transport.h](../Source/QSTP/transport.h) defines synchronous borrowed hooks. The session registry in [qstp.c](../Source/QSTP/qstp.c) manages acquired references, operations, closure and detachment. | Callback state is borrowed. Worker use requires a retained reference and matching release. The native lifecycle and TSan records cover the selected scenario only. |
| Listener | [server.c](../Source/QSTP/server.c), [server.h](../Source/QSTP/server.h), [connections.c](../Source/QSTP/connections.c) and [connections.h](../Source/QSTP/connections.h) manage admission, reservations, worker shutdown and slot reuse. | The [pool check](Results/README.md#resource-ownership) exercised all 100 in-memory reservations. Listener reuse and worker setup failures have distinct results. No live-client capacity rating follows. |
| Logging and portability | [logger.c](../Source/QSTP/logger.c), [logger.h](../Source/QSTP/logger.h) and [qstpcommon.h](../Source/QSTP/qstpcommon.h) cover file logging and platform definitions. | The CMake test target substitutes [test_logger.c](../Source/Tests/test_logger.c). The [separate endpoint observation](Results/README.md#receive-and-endpoint-contracts) measures the production file logger. The [four-owner observation](Results/README.md#resource-ownership) covers shared production logging under TSan. The original LCOV and Clang sets exclude it. |

## Functional source disposition

The [current review](source-inventory.json) covers 57 groups across eight C files and twelve headers. Each of the 222 definition names appears once in the group index. The 153 declaration names include a conditional verifier with two forms. The review records the active contract, source locations, relevant dependency interfaces, SR references and limits. An internal challenge pass checked these assignments against the source and the formal records. This is a scoped engineering disposition. External certification and full security signoff remain ungranted.

The ten documentation dispositions are retained with the function groups. For callers, admission refusal releases a reservation without an admitted-peer terminal callback. The network timeout helper changes the receive setting, while the exchange manages the send setting separately. The signature conversion helper returns the declared scheme enum. The production logger and the inactive test logger have separate evidence. No source or contract was modified.

### SR-12 evidence decision

The [register](campaign.json) links eight existing review groups covering 30 definition names. The primary files are `qstp.c`, `kex.c` and `pki.c`. Their linked contracts also reference `client.c`, `server.c`, `logger.c`, `qstp.h` and `transport.h`. The group index supplies traceability and leaves the original review intact.

**SR-12 remains applicable and blocked.** The retained evidence contains no accepted timing dataset or optimized-image assessment for this product configuration. The [shared controls](dependencies.json) have a different subject. The [updated upstream register](https://github.com/QRCS-CORP/DKTP/blob/681dff458cad0b3ed661cdececc0341de95d8ccc/Assurance/campaign.json) still leaves the selected H-09 backend unidentified. Job durations and instrumented image digests identify executions only. No security signatory, risk exception or alternative method was recorded.

## Historical functional correspondence

The [R03 public logs and reconstructed baseline](Results/historical.json) support five shared observations and 28 signer-specific checks for each of two families under default profile 03. All seven test files match. Nine of 19 original native files and 277 of 341 QSC files match by raw bytes. Converting CRLF to LF accounts for another 42 QSC files. The historical record identifies the definitions and interfaces compared for each decision.

| Case | Observation carried forward | Limit |
|---|---|---|
| 02.01.024 | The malformed signer input produced no request file. | No inference about the internal cause or other encodings. |
| 02.02.001 | The native root passed the self-signed verification path at the recorded time. | The result grants no external signer approval. |
| 02.02.027–029 | The transmit checks rejected oversized input, an invalid cipher state and sequence wrap. Each checked the counter after rejection. | Receive exhaustion, restart and cross-session behavior remain open. |

The [historical record](Results/historical.json) now maps each of the other 28 checks to both original signer logs. Eleven normalized comparisons cover the QSTP adapter, X.509 callers and the selected ML-DSA-87 and SLH-DSA-SHAKE-256f interfaces and templates. Two original include files are bound by their archive digest. The original compile trace for those includes is unavailable. Reuse is limited to the observed function and signer family. No current binary or fixture identity is inferred. The earlier [engineering closure](EngineeringReview.md) covered distribution and documentation.

### Signer results by property

The [campaign register](campaign.json) assigns each of the 28 signer-specific cases to one primary property. Both original signer logs contain each case. The table gives the final three digits of each case ID. The five shared cases above count once across the two logs.

| Property | 02.01 | 02.02 | Evidence for each signer |
|---|---|---|---|
| AT-13 | 021–023 | | File request equality, proof attachment and no file after refused attachment |
| DR-06 | | 002, 013, 015–017, 021 | Certificate path and configured authorization policy |
| SR-01 | | 003, 004, 007–009, 020, 024, 025 | Proof format, input lengths and output capacity |
| AT-06 | | 005, 011, 012, 014 | Signer identity, root binding and permitted role |
| AT-03 | | 006, 010, 026 | Signature and key correspondence |
| SR-06 | | 018, 019, 022, 023 | Provider invocation and software signing results |

The 56 signer-specific observations cover offline credentials. A check against a different root supplies no live transport replay evidence. The [native file checks](Results/README.md#listener-and-file-evidence) have separate execution records.

## Dependency decision

[QSC build 48874052353](https://github.com/QRCS-CORP/QSC/actions/runs/48874052353) at the exact pin passed its aggregate smoke target on Windows, Ubuntu and macOS. The selected FULL baseline build included the fixed ML-KEM-1024 round trip. The build configuration and return condition establish subcase inclusion. The logs report one aggregate verdict per platform.

The original QSTP profile 03 coverage capture separately records ten entries each into the default reference key generation, encapsulation and decapsulation functions. The [dependency record](dependencies.json) accepts functional reliance for that configuration only. All 20 inspected QSA-07A execution indexes use another revision. Their results stay at that revision. Neither the smoke target nor the entry counts establish independent vectors, timing or binary behavior.

## Profile inventory

The [machine-readable inventory](profiles.json) maps each identifier to its exact protocol label, compiled selectors, [native jobs](Results/hosted.json) and [AP08B log](Results/historical.json) where available. The numeric IDs below are hexadecimal. Zero means no selection. A fixed build sends one profile string and requires a matching peer.

| IDs | Build scope at the recorded QSC revision | Evidence and disposition |
|---|---|---|
| 01, 02, 03 | Standard Dilithium/Kyber builds. QSC classes 1, 3 and 5 select ML-DSA-44/ML-KEM-512, ML-DSA-65/ML-KEM-768 and ML-DSA-87/ML-KEM-1024 respectively. | Nine original invocations across the three profiles plus two maintenance invocations on ID 03. Class 5, ID 03, is the default. |
| 06, 07, 08, 09 | Alternate Dilithium/McEliece builds. ML-DSA-65 pairs with 460896. ML-DSA-87 pairs with 6688128, 6960119 and 8192128. | Eight invocations in disposable builds. The workflow replaced the family selector, raised the stack limit and extended the sanitizer deadlines. These results apply to those configurations. |
| 04 | Dilithium with the Kyber-1280 extension. | Historical AP08B record only. Keep the identifier and string intact. |
| 0B–0E | SPHINCS+ with the four larger McEliece sets. | Defined in source. Build and runtime support remain unverified at this pin. |
| 05, 0A | Both require McEliece 348864. | The [pinned QSC header](https://github.com/QRCS-CORP/QSC/blob/1a84e4d21b39bca680b08a7ce67c4ed185c7426b/Source/QSC/qsccommon.h#L1437-L1439) rejects the parameter macro. Exclude both from the build inventory and retain their IDs. |
| 0F–1B | Historical AP08B IDs 15–27 in decimal. | Outside the active registry. The original 17 entries share IDs 01–04 with this source. Matching names alone confer no current execution credit. |

The [active header](../Source/QSTP/qstp.h) defines the family. The [implementation](../Source/QSTP/qstp.c) holds the protocol strings. Apply the same QSC class compiler definition to all components. Adding another family definition alongside the checked-in one does not reproduce the alternate builds. The selectors `QSTP_KEM_PARAMETER_SET` and `QSTP_DSA_PARAMETER_SET` in [asymmetric.h](../Source/QSTP/asymmetric.h) are outside the active include graph. CPU options and offline trust credentials are independent of the protocol identifier.

## Findings and disposition

| ID | Observation | Disposition |
|---|---|---|
| QSTP-01 | The source defines 14 nonzero identifiers. AP08B lists 17. | Inventory reconciled in [profiles.json](profiles.json). Three standard and four alternate builds have observed labels. Five source combinations are unverified at this pin and two are rejected. |
| QSTP-02 | The C name for ID 0x04 ends in `rcs512_shake512`. | Retain the name for source compatibility. The label is `dilithium-s5_kyber-s6_rcs-256_sha3-256` and the RCS key is 32 bytes. No wire or API change. |
| QSTP-03 | The former overview misstated enrollment, transcript inputs, encapsulation outputs and confirmation. | Corrected in the [overview](../README.md#key-exchange). See the [exchange clarification](#exchange-clarification). |
| QSTP-04 | Seven C units lacked notices. The documentation header conflicted with the distribution and the debug signing helper used an empty parameter list. | Restored the project notice on all seven units. Corrected [doxymain.h](../Source/QSTP/doxymain.h), [profile guidance](../Source/QSTP/qstp.h) and both occurrences of the debug helper signature. The [license](../License.txt) is unchanged. |
| QSTP-05 | Clang recorded 15 dead stores in four units. | Removed ten superseded initializations or made them conditional. Moved two offsets inside their external-root branches and removed three final cursor advances. The targeted Clang check reported zero dead stores. [Original observations](Results/README.md#diagnostics) remain available. |
| QSTP-06 | The nested project reused the external checkout cache name. Visual Studio expects a specific directory layout. | Preserved the root separately and restored the cache path after adding QSC. Two consecutive configurations retained the root on both tested platforms. [Build guidance](#build-clarification) gives the solution layout. |

## Maintenance verification

[Native execution](https://github.com/QRCS-CORP/QSTP/actions/runs/52447766250) used [revision 8c5b8f2](https://github.com/QRCS-CORP/QSTP/tree/8c5b8f22575f11c081829a22d08b344fec7ddaba) with QSC `1a84e4d`. Both jobs configured twice, built QSTPTest and passed the three selected suites. The subsequent workflow check treated the literal `[FAIL]` in the informational footer as a verdict, leaving both GitHub jobs marked failed. [Hosted log verification and Clang execution](https://github.com/QRCS-CORP/QSTP/actions/runs/52448127650) verified both original archives against the exact expected verdict sets without repeating native execution. The corrected parser checks verdict lines, rejects duplicates and includes positive and negative controls.

| Configuration | Verified outcome | Original archive |
|---|---|---|
| Ubuntu 24.04 x64, Clang 18 Debug | 48 named checks, 3 suites, checkout root retained | [18113308335.zip](Results/PA02/18113308335.zip) |
| Windows Server 2022 x64, MSVC Release | 46 named checks, 3 suites, checkout root retained | [18113747032.zip](Results/PA02/18113747032.zip) |
| Ubuntu 24.04, clang-tidy 18.1.3 | Both verdict lists verified. Four files processed with zero DeadStores diagnostics. The compilation database matches the Ubuntu build byte for byte. | [18115030134.zip](Results/PA02/18115030134.zip) |

The 94 passing instances represent 48 distinct checks. Only POSIX builds select file-mode tests 01.03.008 and 01.03.009. Both executions used ID 03 and skipped offline PKI. The conditional root offsets were reviewed by inspection. The [register](campaign.json) records the changed input hashes, original GitHub conclusions, verification job, commands through the pinned workflows and archive digests. The [earlier inventory](source-inventory.json) and all earlier qualification artifacts remain intact.

## Exchange clarification

For the [reviewed public implementation](../Source/QSTP/kex.c), the server certificate is provisioned in advance. The first digest combines the two certificate hashes. The client sends the KEM ciphertext while the shared secret remains local. Each endpoint uses the name `QSTP-1.4-SESSION` and final digest with cSHAKE-256 for session derivation. The separate ratchet uses cSHAKE-512. The final handshake message conveys the 32-byte transcript digest. When privileged work requires peer key confirmation, the application must first receive an authenticated application response.

## Build clarification

The checked-in [Visual Studio solution](../Source/QSTP.sln) resolves the dependency at `QSC/QSC/QSC.vcxproj` relative to the public repository root. The local projects are `Source/QSTP/QSTP.vcxproj` and `Source/Tests/QSTPTest.vcxproj`. The test project's `QscSourceDir` override applies to that project only. The Windows hosted build uses the root [CMake project](../CMakeLists.txt) and Ninja.

Building the pinned QSC checkout requires CMake 3.21 or later. The parent project accepts 3.20 with a matching prebuilt library. For a QSC checkout under `qsc-dependency`, supply `-DQSC_SOURCE_DIR:PATH="$PWD/qsc-dependency"` when configuring a new build or repairing a stale cache from the repository root in a POSIX shell. Subsequent configurations reuse the checkout path. For optional offline PKI qualification, [the runner](../Source/Tests/qstptest.c) requires six existing absolute paths in the [documented order](Tests/README.md#reproduction-inputs). A bare filename fails the path check.

## Conclusion

The implementation and its documentation agree on the reviewed exchange, the fixed profile choice and the distinction between transcript acknowledgement and traffic key confirmation. Profile `0x04` keeps its compatibility name. The [profile table](#profile-inventory) identifies which combinations were actually exercised. The [qualification decision](README.md#qualification-decision) limits reuse of these results to the recorded configurations.
