# QSTP: Quantum Secure Tunneling Protocol

## Introduction

[![Build](https://github.com/QRCS-CORP/QSTP/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSTP/actions/workflows/build.yml)
[![CodeQL](https://github.com/QRCS-CORP/QSTP/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/QRCS-CORP/QSTP/actions/workflows/codeql-analysis.yml)
[![CodeFactor](https://www.codefactor.io/repository/github/qrcs-corp/qstp/badge)](https://www.codefactor.io/repository/github/qrcs-corp/qstp)
[![Platforms](https://img.shields.io/badge/build%20targets-Linux%20%7C%20macOS%20%7C%20Windows-blue)](https://qrcscorp.ca/technology/qstp.html)
[![Documentation](https://img.shields.io/badge/docs-QRCS%20publications-brightgreen)](https://qrcscorp.ca/documents/specification/qstp_specification.pdf)
[![Security Policy](https://img.shields.io/badge/security-policy-blue)](https://github.com/QRCS-CORP/QSTP/security/policy)
[![License: QRCS-PREL](https://img.shields.io/badge/License-QRCS--PREL-blue.svg)](License.txt)
[![Language](https://img.shields.io/static/v1?label=Language&message=C&color=blue)](Source/QSTP/qstp.h)
[![GitHub release](https://img.shields.io/github/v/release/QRCS-CORP/QSTP?sort=date)](https://github.com/QRCS-CORP/QSTP/releases)
[![GitHub Last Commit](https://img.shields.io/github/last-commit/QRCS-CORP/QSTP/main)](https://github.com/QRCS-CORP/QSTP/commits/main)
[![Custom: Standard](https://img.shields.io/static/v1?label=Coding%20Standard&message=MISRA--aligned&color=blue)](https://qrcscorp.ca/technology/qstp.html)
[![Custom: Target](https://img.shields.io/static/v1?label=Target%20Industry&message=Financial/Defense&color=brightgreen)](https://qrcscorp.ca/technology/qstp.html)

**QSTP** lets a client establish an encrypted, bidirectional connection to a server whose identity it already trusts. An offline root authority issues the server certificate. The client checks the expected certificate, verifies the server's signed exchange and derives separate traffic keys for sending and receiving. Applications decide who may use the connection.

Both sides must use the same compiled cryptographic profile. The handshake carries the selected profile and offers no negotiation or fallback.

---

## Public proof of concept

This repository contains the native QSTP library and the QSTPTest regression harness for research and evaluation under [QRCS-PREL](License.txt). The client, root and server C files implement library roles. Build and run [QSTPTest](#compilation) to evaluate the protocol. See the [QSTP product and licensing page](https://qrcscorp.ca/technology/qstp.html) for commercial integration and support.

---

## Documentation

Current QSTP technical publications are maintained by QRCS Corporation at `qrcscorp.ca`. The repository no longer hosts a generated Doxygen website or copies of the protocol publications.

| Resource | Description |
|---|---|
| [Technical Specification](https://qrcscorp.ca/documents/specification/qstp_specification.pdf) | Protocol definition, trust model, packet formats, cryptographic configuration and native interface reference. |
| [Formal Analysis](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) | Security assumptions, cryptographic reasoning and formal analysis material. |
| [Executive Summary](https://qrcscorp.ca/documents/summary/qstp_summary.pdf) | Protocol overview, architecture, key properties and applications. |

---

## Implementation assurance

Two connections to the same server can carry different messages at the same time. If one closes during a key change, what happens to the other? QRCS tested this by opening two connections between separate processes, sending a different marker on each and returning the replies in reverse order. One connection stopped before transferring its update. The other continued exchanging authenticated data with its new keys.

| What QRCS checked | Method and result |
|---|---|
| [Credentials, records and failures](Assurance/Tests/README.md) | The native runner checked certificate handling, fragmented reads, size limits, shutdown and listener reuse. **17/17 invocations passed** across seven profile labels. The 48 recurring checks and ten additional fault cases produced 826 passing observations of 58 distinct checks. |
| [Two live connections](Assurance/Results/README.md#receive-and-endpoint-contracts) | Client and server logs agreed on **all six application records**. The test used two Linux processes running the same implementation on profile 03. |
| [Resource ownership](Assurance/Results/README.md#resource-ownership) | The tests forced allocation and worker failures, filled and reused a 100-slot pool and checked four overlapping users of the file logger. **All six cases passed.** |
| [Receive order](Assurance/Results/README.md#receive-and-endpoint-contracts) | A bounded checker verified **seven assertions** about handshake positions and packet order. The reporting job failed when it misread the final status. The saved solver output preserves the individual verdicts. |
| [Protocol models](Assurance/Results/README.md#formal-analysis) | Tamarin verified 15 statements and found three example traces. Z3 checked ten state transitions or invariants. The results support 17 objectives within the models' assumptions. |
| [Maintenance](Assurance/SourceReview.md#maintenance-verification) | Ubuntu passed 48 checks and Windows passed 46. Two file permission checks apply only on POSIX systems. Both jobs failed after testing when a footer was read as a failure. A separate review verified both logs. |

**Conclusion.** On 30 December 2026 the project owner closed the engineering review for the [measured scope](Assurance/README.md#scoped-engineering-acceptance). Full qualification remains blocked at PA-02. The [coverage measurements](Assurance/Results/README.md#coverage-decisions) fell below the line and branch targets. CodeQL findings still require review, and the product timing and optimized binary assessment remains deferred.

[Assurance report](Assurance/README.md) · [Test results](Assurance/Results/README.md) · [Source review](Assurance/SourceReview.md) · [Qualification register](Assurance/campaign.json)

---

## Overview

The root domain security server issues the server certificate offline. The client receives the trusted root certificate and the expected server certificate during provisioning. It validates the enrolled pair before connecting. Operators can use a native self-signed QSTP root or require a separate X.509 authorization proof at enrollment. The root authority need not be online for a connection.

QSTP authenticates the server to the client. Applications supply any required client identity checks and access control. Operators control trust distribution, credential replacement, revocation policy, clock synchronization and endpoint storage.

### Key properties

- The peers use a fixed compiled profile. The handshake carries the profile identifier without negotiating a fallback.
- The server signs a commitment to its ephemeral encapsulation key and the certificate-bound transcript.
- The session KDF derives separate directional material. The final handshake response acknowledges the transcript. The first valid protected record in each direction confirms possession of that direction’s traffic key.
- The record layer uses RCS, a sequence number, time checks and the serialized header as associated data. A separate authenticated ratchet operation updates traffic state.
- The [formal analysis](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) describes the assumptions for forward secrecy, including ephemeral material erasure. The assurance record distinguishes these design arguments from measured implementation results.

---

## Compiled profiles

The checked-in [configuration](Source/QSTP/qstp.h) selects one Dilithium/Kyber pairing. With the [pinned QSC source](https://github.com/QRCS-CORP/QSC/blob/1a84e4d21b39bca680b08a7ce67c4ed185c7426b/Source/QSC/qsccommon.h), the default is **0x03**. Build both peers with matching algorithm settings.

| ID | QSC compiler definition | Signature | Encapsulation |
|---|---|---|---|
| 0x01 | `QSC_TLS_SECURITY_CLASS_1` | ML-DSA-44 | ML-KEM-512 |
| 0x02 | `QSC_TLS_SECURITY_CLASS_3` | ML-DSA-65 | ML-KEM-768 |
| 0x03 | `QSC_TLS_SECURITY_CLASS_5` (default) | ML-DSA-87 | ML-KEM-1024 |

Set any explicit class consistently for QSC, the core and the harness. These are compiler definitions. The default CMake build needs no override. The protocol strings retain their Dilithium and Kyber names. The transport uses RCS-256, SHA3-256 for transcript hashing, cSHAKE-256 for session derivation and cSHAKE-512 for ratcheting.

Four more profiles were exercised with McEliece in temporary build copies. See the [profile inventory](Assurance/SourceReview.md#profile-inventory) for their exact scope, the two identifiers rejected by the pinned dependency, the unverified alternatives and the historical AP08 records.

---

## Key exchange

The [client](Source/QSTP/client.c) and [server](Source/QSTP/server.c) use two request–response pairs. The following describes the inputs to [key exchange](Source/QSTP/kex.c) in the reviewed implementation.

| Message | Wire content and local processing |
|---|---|
| Client connect request | The client sends the enrolled server serial and profile string. The initial transcript is SHA3-256 over the concatenated root and server certificate digests. |
| Server connect response | The server sends the signed digest and ephemeral KEM public key. The digest covers the response header, initial transcript and public key. Both sides incorporate it into the transcript. |
| Client exchange request | The client sends the KEM ciphertext. The shared secret stays local. Both sides incorporate the ciphertext into the transcript and derive keys with cSHAKE-256, the name `QSTP-1.4-SESSION` and the final transcript as customization. |
| Server exchange response | The server returns the final 32-byte transcript digest. The client compares it with its local value before accepting the handshake. |

When privileged work requires confirmation of the server’s traffic key, the application must first receive an authenticated application response. See the [technical specification](https://qrcscorp.ca/documents/specification/qstp_specification.pdf), sections 4.3 and 6.5.

---

## Applications

QSTP is well-suited for controlled client/server environments requiring **server-authenticated** encrypted communications, particularly where long-term confidentiality and a post-quantum key exchange are desired:

- Client registration and onboarding on managed networks
- Secure cloud storage access
- Hub-and-spoke enterprise communications
- Financial services: commodity trading and electronic currency exchange
- Defense and government classified communications
- IoT device provisioning and secure telemetry
- Enterprise application and service-to-service authenticated channels
- Secure administrative application transport and appliance management planes

---

## Performance and Scalability

The QSTP server is a multithreaded native implementation designed to maintain a separately keyed encrypted connection for each admitted client. Ephemeral KEM key material is generated per exchange, and connection workers enforce transport and shutdown lifecycle requirements. The native connection registry uses a configurable capacity bound: `QSTP_CONNECTIONS_MAX` is **100** in this revision. A higher value requires resource planning, matching qualification and deployment-specific benchmarking.

Connection-state, certificate and packet memory requirements depend on the compiled cryptographic profile and supported platform. The native library exposes bounded records, transport callbacks and connection controls. No particular concurrent-user count or throughput is guaranteed by source availability alone; use published qualification evidence and hardware-specific measurements when sizing a deployment.

---

## Compilation

QSTP uses the [QSC Cryptographic Library](https://github.com/QRCS-CORP/QSC), a portable cryptographic library with post-quantum, symmetric, hash, networking and platform utilities. Compatible QSC and QSTP sources must be compiled with matching algorithm strengths, CPU instruction sets and binary runtime assumptions.

### Prerequisites

| Tool | Requirement |
|---|---|
| Windows | Visual Studio 2022 or newer, with the C/C++ toolchain |
| Linux | GCC or Clang with compatible QSC library and headers |
| macOS | Clang with compatible QSC library and headers |
| CMake | 3.21+ when building the pinned QSC source, 3.20+ with a compatible prebuilt QSC library. The hosted workflow uses Ninja. |
| Dependency | [QSC Library](https://github.com/QRCS-CORP/QSC) built for the same cryptographic and ISA profile |

---

### Windows (MSVC)

[Source/QSTP.sln](Source/QSTP.sln) contains QSC, the native library and QSTPTest. For the checked-in project references, the following paths are relative to the public repository root.

| Component | Expected project file |
|---|---|
| Dependency | `QSC/QSC/QSC.vcxproj` |
| Protocol | `Source/QSTP/QSTP.vcxproj` |
| Regression harness | `Source/Tests/QSTPTest.vcxproj` |

The solution resolves QSC through `..\QSC\QSC` from the solution directory. A separate QSC clone stores the project under `Source/QSC`. To use that layout directly, use the CMake instructions below. Setting the test project’s `QscSourceDir` alone leaves the other project references unchanged.

Keep the compiler runtime, ISA and algorithm settings aligned across all three projects. Build the dependency, the protocol and then the tests. The hosted Windows record covers the CMake target. Physical ARM64 qualification is separate.

#### Local Protocol Qualification (Visual Studio)

The repository's supported local entry point is the **QSTPTest** console executable, not the removed Root/Server/Client demonstration applications.

```text
QSTPTest
QSTPTest --pause
QSTPTest C:\fixtures\signer.der C:\fixtures\anchor.der C:\fixtures\signer-key.der C:\fixtures\wrong-key.der C:\fixtures\root.qrr C:\fixtures\proof.qrp
```

The six optional absolute fixture paths must identify **existing, disposable test credentials** and enable offline enterprise-PKI verification tests. The runner prints numbered `[PASS]` and `[FAIL]` results with a final summary. It creates isolated temporary test directories rather than project-local debug log files. The optional pause is intended for interactive console runs; unattended qualification should remain nonblocking.

---

### CMake on Linux, macOS and Windows

The repository-root CMake project builds the native public test runner on Linux, macOS and Windows. The hosted build uses the matching QSC revision `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`.

From the repository root (POSIX shell; adapt paths for a Windows developer prompt):

```sh
git clone https://github.com/QRCS-CORP/QSC.git qsc-dependency
git -C qsc-dependency checkout 1a84e4d21b39bca680b08a7ce67c4ed185c7426b
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DQSC_SOURCE_DIR="$PWD/qsc-dependency"
cmake --build build
ctest --test-dir build --output-on-failure
```

Reconfigure with `cmake -S . -B build`. For an older build directory that cached the nested QSC source folder, supply `-DQSC_SOURCE_DIR:PATH="$PWD/qsc-dependency"` once to restore the checkout root. The public CMake target links the test logger and seven native implementation units.

See the [engineering review](Assurance/EngineeringReview.md) and [assurance evidence](Assurance/README.md) for the tested scope.

The following compiler flags are examples of **x86/x64 build-target capabilities**, not a requirement or guarantee for every QSTP build. Choose flags supported by the physical CPU and the corresponding QSC configuration.

#### Compiler Flag Reference

**AVX (256-bit FP/SIMD)**

```text
-msse2 -mavx -maes -mpclmul -mrdrnd -mbmi2
```

| Flag | Purpose |
|---|---|
| `-msse2` | Baseline x86_64 SSE2 |
| `-mavx` | 256-bit FP/SIMD |
| `-maes` | AES-NI hardware acceleration where used by QSC |
| `-mpclmul` | Carry-less multiply support |
| `-mrdrnd` | Hardware random-number instruction, where enabled and supported |
| `-mbmi2` | Bit manipulation (PEXT/PDEP) |

**AVX2 (256-bit integer SIMD)**

```text
-msse2 -mavx -mavx2 -maes -mpclmul -mrdrnd -mbmi2
```

| Flag | Purpose |
|---|---|
| `-mavx2` | 256-bit integer and FP SIMD |
| *(others as above)* | Additional supported x86 processor extensions |

**AVX-512 (512-bit SIMD)**

```text
-msse2 -mavx -mavx2 -mavx512f -mavx512bw -mvaes -maes -mpclmul -mrdrnd -mbmi2
```

| Flag | Purpose |
|---|---|
| `-mavx512f` | AVX-512 Foundation instructions |
| `-mavx512bw` | 512-bit byte/word integer operations |
| `-mvaes` | Vector-AES, when available to the build |
| *(others as above)* | Additional supported x86 processor extensions |

---

## Cryptographic Dependencies

QSTP depends on the [QSC Cryptographic Library](https://github.com/QRCS-CORP/QSC) for all underlying cryptographic operations, including post-quantum primitives, symmetric ciphers, hash functions, and random number generation. It also uses QSC platform facilities for network transport, timing, memory and threading. The public QSTP protocol source is not a standalone substitute for the matching QSC library.

A usable deployment or interoperability evaluation must identify the exact QSC revision, QSTP configuration and CPU instruction-set profile.

---

## License

> **Investment Inquiries:**  
> QRCS is currently seeking a corporate investor for this technology. Parties interested in licensing or investment are invited to contact us at [contact@qrcscorp.ca](mailto:contact@qrcscorp.ca) or visit [https://www.qrcscorp.ca](https://www.qrcscorp.ca) for a full inventory of our products and services.

> **Patent Notice:**  
> One or more patent applications (provisional and/or non-provisional) covering aspects of this software have been filed with the United States Patent and Trademark Office (USPTO). Unauthorized use may result in patent infringement liability.

**License and Use Notice (2025–2026)**

This repository contains cryptographic reference implementations, test code, and supporting materials published by Quantum Resistant Cryptographic Solutions Corporation (QRCS) for the purposes of public review, cryptographic analysis, interoperability testing, and evaluation.

All source code and materials in this repository are provided under the **Quantum Resistant Cryptographic Solutions Public Research and Evaluation License (QRCS-PREL), 2025–2026**, unless explicitly stated otherwise.

This license permits non-commercial research, evaluation, and testing use only. It does not permit production deployment, operational use, or incorporation into any commercial product or service without a separate written agreement executed with QRCS.

The public availability of this repository is intentional and is provided to support cryptographic transparency, independent security assessment, and compliance with applicable cryptographic publication and export regulations.

Commercial use, production deployment, supported integration builds and incorporation into products or services require a separate written commercial license and, where applicable, a support agreement. This publication is not an assertion of FIPS 140-3 validation, government certification or independent product security certification.

For licensing and supported implementations, see [QSTP at QRCS Corporation](https://qrcscorp.ca/technology/qstp.html) or contact [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca).

*Quantum Resistant Cryptographic Solutions Corporation, 2026. All rights reserved.*
