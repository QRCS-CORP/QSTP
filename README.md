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

**QSTP** is a post-quantum secure tunneling protocol that integrates authenticated key establishment and encrypted communications into a single, self-contained specification. Engineered for long-term protection against classical and quantum-era threats, QSTP uses root-authorized server identity, a signed ephemeral key exchange, transcript-bound key derivation and authenticated transport. Unlike negotiable multiprotocol stacks such as TLS or SSH, each QSTP build uses a fixed, explicitly selected cryptographic profile. Peers must agree on that profile; the handshake does not negotiate an alternative or fall back to classical-only primitives.

---

## Public Proof of Concept and QSTP Enterprise SDK

**This repository is the public QSTP proof-of-concept implementation.** It contains the native protocol library, its headers, and one regression/qualification test project. It is published to facilitate cryptographic review, protocol evaluation, interoperability research and independent examination of the implementation. It is licensed under the [QRCS Public Research and Evaluation License (QRCS-PREL)](License.txt); the publication of source code does not grant commercial or production-use rights.

**QSTP Enterprise (QSTPE)** is the separately licensed, private commercial software development kit, intended for software vendors, enterprise application developers, service operators and secure-appliance manufacturers integrating QSTP into their own products. It is built around the same QSTP native protocol core, with a stable integration boundary, language wrappers and complete deployment-oriented tooling. **QSTP Enterprise is the product name; QSTPE is the repository/project identifier.**

### QSTP Enterprise SDK Capabilities

| Component | Integration capability |
|---|---|
| **Native C SDK and ABI** | Versioned native ABI with opaque handles, defined ownership and lifecycle rules, consistent error/status mapping, supported-profile discovery, size/capability queries and shared/static library integration. |
| **Language wrappers** | C++ RAII bindings, C#/.NET, Rust, Python, Java and Go interfaces, including native interoperability and language-specific qualification suites. |
| **Session and transport control** | Client connection and server listener workflows, IPv4/IPv6 transport, binary authenticated send/receive, orderly closure, error handling, bounded framing, deadlines, cancellation and optional simultaneous full-duplex traffic. |
| **Root and credential management** | Offline native root creation, server-identity generation and signing, public trust distribution, certificate validation, import/export and credential rollover workflows. |
| **Enterprise PKI connector** | Optional externally authorized QSTP root signing with validated X.509 trust chains, dedicated signing credentials and offline request/proof workflows; independent self-signed QSTP roots remain supported. |
| **Reference applications** | Standalone Root, Client and Server applications, secure echo, multi-client communication, request/response, binary file transfer, authenticated key ratcheting and certificate rollover examples. |
| **Qualification and developer resources** | SDK API documentation, integration and operational guides, wrapper references, test suites, interoperability evidence, security/lifecycle tests and build/package instructions. |

The standalone **Root, Client and Server example applications are no longer part of the public QSTP repository**. They and the SDK-specific API/ABI, wrappers, tools and sample projects are provided in the private **QSTP Enterprise** repository. The `Source/QSTP/client.c`, `Source/QSTP/root.c` and `Source/QSTP/server.c` files in this public repository are **native library components**, not the removed standalone applications.

For **commercial licensing, enterprise integration and QSTP Enterprise SDK information**, visit the [QSTP product and licensing page](https://qrcscorp.ca/technology/qstp.html) or contact [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca).

---

## Documentation

Current QSTP technical publications are maintained by QRCS Corporation at `qrcscorp.ca`. The repository no longer hosts a generated Doxygen website or copies of the protocol publications.

| Resource | Description |
|---|---|
| [Technical Specification](https://qrcscorp.ca/documents/specification/qstp_specification.pdf) | Protocol definition, trust model, packet formats, cryptographic configuration and native interface reference. |
| [Formal Analysis](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) | Security assumptions, cryptographic reasoning and formal analysis material. |
| [Executive Summary](https://qrcscorp.ca/documents/summary/qstp_summary.pdf) | Protocol overview, architecture, key properties and applications. |

SDK API manuals, integration guides, provisioning guidance and example references are supplied with **QSTP Enterprise**.

---

## Overview

QSTP establishes an encrypted tunnel between a client and server using a three-party, root-anchored trust model. A **Root Domain Security Server (RDS)** acts as the certificate authority, issuing signed certificates to servers and distributing its public verification certificate to all clients in the domain. Clients validate the server certificate under a trusted root and authenticate its signed ephemeral key material as part of the connection establishment, providing server identity assurance before the protected channel is accepted. 

The protocol can operate with a native self-signed QSTP root without external PKI infrastructure. An **optional externally authorized root** permits integration with a validated enterprise X.509 trust chain. Ordinary connection establishment does not depend on the root authority being online. All cryptographic parameters are selected at compile time for each compatible build, avoiding cipher-suite negotiation and classical-only fallback. Certificate trust, expiry and any external revocation policy remain deployment responsibilities. 

### Key Properties

- **Post-quantum cryptography** — NIST-standardized algorithms and additional PQC candidates supplied by QSC, selected by the compiled profile
- **Transcript binding** — session keys are derived from a running hash of the complete protocol transcript, cryptographically committing them to every exchanged message
- **Forward secrecy** — ephemeral encapsulation keys are generated per-session and securely destroyed immediately after use
- **Explicit key confirmation** — the server's final transcript hash is sent to the client; the session is not established unless both parties hold an identical transcript
- **Minimal attack surface** — no algorithm negotiation, no fallback cipher paths, no protocol versioning surface
- **MISRA-adjacent coding discipline** — portable C implementation maintained under the QRCS Universal Software Engineering and Coding Standard
- **Bounded transport and error handling** — record-length validation, transport EOF handling, cancellation and connection deadlines
- **Authenticated traffic-key updates** — controlled ratcheting and explicit session teardown
- **Dual trust models** — independent QSTP root operation and optional enterprise PKI authorization

---

## Cryptographic Primitives

QSTP combines post-quantum KEM and signature implementations supplied by QSC with NIST SHA-3-derived primitives and QRCS authenticated transport. Not every available scheme is a finalized NIST standard; the selection below describes compile-time configuration families, not interchangeable on-wire algorithms.

### Key Encapsulation (KEM)

| Algorithm | NIST Security Level | Standard |
|---|---|---|
| ML-KEM (Kyber) | 1 / 3 / 5 | NIST FIPS 203 |
| Classic McEliece | Candidate parameter sets | NIST PQC submission (not a FIPS-standardized KEM) |

Classic McEliece or Kyber / ML-KEM is used according to the compiled QSTP and QSC configuration. Encapsulation keys are ephemeral; a fresh key pair is generated for each session, and the ephemeral private key is disposed of after decapsulation. Profile and parameter-set compatibility are required at both endpoints.

### Digital Signatures

| Algorithm | NIST Security Level | Standard |
|---|---|---|
| ML-DSA (Dilithium) | 2 / 3 / 5 | NIST FIPS 204 |
| SLH-DSA (SPHINCS+) | 1 / 3 / 5 | NIST FIPS 205 |

Dilithium / ML-DSA or SPHINCS+ / SLH-DSA, as compiled, is used to authenticate the server's ephemeral public encapsulation key and sign native root/server credentials. Optional external-root authorization additionally validates the approved enterprise signing credentials and trust chain.

### Symmetric AEAD Cipher

The current public implementation uses **RCS (Rijndael Cryptographic Stream)** as its supported authenticated transport cipher. Transport-cipher selection is not negotiated at runtime.

| Cipher | Construction | Authentication | Status |
|---|---|---|---|
| **RCS** (Rijndael Cryptographic Stream) | QRCS wide-block Rijndael-derived authenticated stream construction | KMAC/QMAC as configured | **Supported in this source revision** |
| **AES-256-GCM** | AES-256 in Galois/Counter Mode | GHASH | **Disabled in this revision** pending per-record nonce/state handling |

RCS uses a 256-bit Rijndael-derived state and a modified key schedule, with authenticated transport processing through QSC. The precise algorithm strength and authentication configuration are determined by the paired build.

AES-256-GCM was described as a transport alternative in earlier publications. It is **not an enabled QSTP transport option in this archive**: `Source/QSTP/qstp.h` rejects configurations that omit `QSTP_USE_RCS_ENCRYPTION`. This distinction avoids advertising an unsupported mode.

### Hash and Key Derivation

| Primitive | Algorithm | Purpose |
|---|---|---|
| Hash | SHA3-256 (Keccak) | Certificate binding and transcript hashing |
| KDF | cSHAKE-256 / cSHAKE-512 (by profile) | Session key derivation from shared secret and transcript |

---

## Key Exchange Protocol

The QSTP handshake is a three-round authenticated key exchange between client and server, with the root domain security server participating offline through certificate issuance.

### Trust Model

```
Root Domain Security Server (RDS)
        │
        │  Signs server certificate (offline)
        ▼
    QSTP Server ──── presents signed certificate ────► Client
                                                          │
                                               Authenticates server using
                                               root public certificate
```

The client holds a trusted root public verification certificate. It uses this to authenticate the server certificate, which in turn authenticates the ephemeral encapsulation key for the current session. The native QSTP handshake **authenticates the server to the client**; application-level client authentication and access control must be provided separately when required.

### Exchange Sequence
```
Legend:
  C        = Client
  S        = Server
  H        = SHA3-256
  KEM      = Key Encapsulation Mechanism
  SIG      = Dilithium or SPHINCS+ Signature
  cSHAKE   = Customizable SHAKE-256 KDF
  sch      = Running transcript hash
  phdr     = Serialized packet header
  pk_kem   = Ephemeral public encapsulation key

Round 1  C → S :  serial || cfg
                  sch₀ = H(cfg || serial || root_verkey)

Round 2  S → C :  SIG(H(phdr || sch₀ || pk_kem)) || pk_kem
                  sch₁ = H(sch₀ || H(phdr || sch₀ || pk_kem))

Round 3  C → S :  KEM_Encaps(pk_kem) → ciphertext || secret
                  sch₂ = H(sch₁ || ciphertext)
                  session_keys = cSHAKE(secret, sch₂)

Confirm  S → C :  sch₂
                  C verifies sch₂ matches local transcript
                  Session established only on exact match
```

Session keys are derived using `cSHAKE(shared_secret, transcript_hash)` under the selected configuration, binding traffic protection to the authenticated key exchange. The server transmits the final transcript hash as explicit key confirmation. The client rejects a mismatch before accepting the connection as established. The sequence above is a conceptual outline; the specification contains the normative packet and state-machine definitions.

### Security Properties

| Property | Mechanism |
|---|---|
| Server authentication | Root-signed certificate verified before key exchange begins |
| Forward secrecy | Ephemeral KEM keys generated per-session, destroyed after decapsulation |
| Transcript integrity | SHA3-256 running hash commits every protocol message into derived keys |
| Key confirmation | Server returns transcript hash; client verifies before accepting session |
| Replay resistance | Per-session ephemeral keys with packet sequence number validation |
| Downgrade resistance | No runtime algorithm negotiation; all parameters fixed at compile time |
| Message protection | AEAD authentication, checked record lengths and sequence validation |
| Root trust | Native QSTP root signing or explicitly authorized external-root verification |
| Lifecycle control | Bounded connection admission, close, cancellation, deadline and worker cleanup |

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

The QSTP server is a multithreaded native implementation designed to maintain a separately keyed encrypted connection for each admitted client. Ephemeral KEM key material is generated per exchange, and connection workers enforce transport and shutdown lifecycle requirements. The native connection registry uses a configurable capacity bound: `QSTP_CONNECTIONS_MAX` is **100** in this uploaded source revision. A higher value requires resource planning, matching qualification and deployment-specific benchmarking.

Connection-state, certificate and packet memory requirements depend on the compiled cryptographic profile and supported platform. The current implementation includes bounded records, finite operation deadlines, cancellation and optional full-duplex operation. No particular concurrent-user count or throughput is guaranteed by source availability alone; use published qualification evidence and hardware-specific measurements when sizing a deployment.

---

## Compilation

QSTP uses the [QSC Cryptographic Library](https://github.com/QRCS-CORP/QSC), a portable cryptographic library with post-quantum, symmetric, hash, networking and platform utilities. Compatible QSC and QSTP sources must be compiled with matching algorithm strengths, CPU instruction sets and binary runtime assumptions.

### Prerequisites

| Tool | Requirement |
|---|---|
| Windows | Visual Studio 2022 or newer, with the C/C++ toolchain |
| Linux | GCC or Clang with compatible QSC library and headers |
| macOS | Clang with compatible QSC library and headers; qualify this environment separately |
| CMake | Only when using an updated QSTP core-only CMake project; obsolete application-target build scripts do not match this archive |
| Dependency | [QSC Library](https://github.com/QRCS-CORP/QSC) built for the same cryptographic and ISA profile |

---

### Windows (MSVC)

The public `QSTP.sln` now contains the **QSC dependency**, the **QSTP native library** and a **single QSTPTest project**. It no longer contains the standalone Root, Server and Client example projects, which are maintained in QSTP Enterprise.

> **Critical:** The `Enable Enhanced Instruction Set` property and applicable architecture and cryptographic settings must be compatible across QSC, QSTP and QSTPTest in both Debug and Release configurations. Mismatched intrinsics settings can produce incompatible ABI layouts and undefined behavior.

**Build order:**
1. Build the matching **QSC** cryptographic library.
2. Build the public **QSTP** library.
3. Build and run **QSTPTest**.

**Include path configuration:**
If source folders are not placed at their referenced locations, update the paths under `Configuration Properties → C/C++ → General → Additional Include Directories` and the corresponding project references.

Expected sibling directory layout:

```text
Projects/
├── QSC/
│   └── QSC/QSC.vcxproj
└── QSTP/
    ├── QSTP.sln
    ├── QSTP/QSTP.vcxproj
    └── Tests/QSTPTest.vcxproj
```

The QSTP project includes `$(SolutionDir)..\QSC\QSC`; its project reference expects a matching QSC project at that location. The test project's source directory can be set with `QscSourceDir` where required. Use the configurations defined in the checked-in project files, and do not infer physical ARM64 qualification merely from the presence of an ARM64 configuration.

#### Local Protocol Qualification (Visual Studio)

The repository's supported local entry point is the **QSTPTest** console executable, not the removed Root/Server/Client demonstration applications.

```text
QSTPTest
QSTPTest --pause
QSTPTest signer.der anchor.der signer-key.der wrong-key.der root.qrr proof.qrp
```

The six optional fixture paths must identify **existing, disposable test credentials** and enable offline enterprise-PKI verification tests. The runner prints numbered `[PASS]` and `[FAIL]` results with a final summary. It creates isolated temporary test directories rather than project-local debug log files. The optional pause is intended for interactive console runs; unattended qualification should remain nonblocking.

---

### macOS / Linux (Clang or GCC)

The repository-root CMake project builds the native public test runner on Linux, macOS and Windows. The hosted build uses the matching QSC revision `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`.

From the repository root (POSIX shell; adapt paths for a Windows developer prompt):

```sh
git clone https://github.com/QRCS-CORP/QSC.git qsc-dependency
git -C qsc-dependency checkout 1a84e4d21b39bca680b08a7ce67c4ed185c7426b
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DQSC_SOURCE_DIR="$PWD/qsc-dependency"
cmake --build build
ctest --test-dir build --output-on-failure
```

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

A usable deployment or interoperability evaluation must identify the exact QSC revision, QSTP configuration and CPU instruction-set profile. The root/server/client *protocol roles* remain part of the core; standalone role applications and high-level integration tooling are supplied by QSTP Enterprise.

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

For QSTP Enterprise SDK capabilities, licensing and supported implementations, see [QSTP at QRCS Corporation](https://qrcscorp.ca/technology/qstp.html) or contact [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca).

*Quantum Resistant Cryptographic Solutions Corporation, 2026. All rights reserved.*
