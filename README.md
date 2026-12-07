# QSTP — Quantum Secure Tunneling Protocol

[![Build](https://github.com/QRCS-CORP/QSTP/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSTP/actions/workflows/build.yml)
[![CodeQL](https://github.com/QRCS-CORP/QSTP/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/QRCS-CORP/QSTP/actions/workflows/codeql-analysis.yml)
[![License: QRCS-PREL](https://img.shields.io/badge/license-QRCS--PREL-blue)](License.txt)
[![Language: C](https://img.shields.io/badge/language-C-blue)](QSTP/qstp.h)

**QSTP** is a native post-quantum secure transport protocol for establishing authenticated, encrypted channels between a client and an application server. It combines root-anchored server identity, signed ephemeral key establishment, transcript-bound key derivation and authenticated transport in a fixed cryptographic configuration.

## Public proof of concept and commercial SDK

**This is the public QSTP proof-of-concept and research implementation.** It contains the protocol core and its native qualification tests for independent review, interoperability research, cryptographic analysis and non-commercial evaluation. It is distributed under the **QRCS Public Research and Evaluation License (QRCS-PREL)**. Public source availability does not grant production or commercial-use rights.

**QSTP Extended (QSTPE)** is the separately licensed, private commercial SDK for developers integrating QSTP into applications, services and network appliances. It extends the same native protocol implementation with a versioned integration interface, language bindings, provisioning tools, reference applications and customer-oriented documentation.

### What QSTP Extended provides

| SDK capability | Developer benefit |
|---|---|
| **Versioned native C ABI** | Exported API with opaque handles, status/error mapping, ABI and cryptographic-profile discovery, explicit data ownership and lifecycle management. |
| **Language integrations** | C++, C#/.NET, Rust, Python, Java and Go bindings, with language-specific integration and interoperability tests. |
| **Managed client/server sessions** | Connection setup and teardown, IPv4/IPv6 transports, authenticated send/receive, optional full-duplex exchange, timeouts, deadlines and cancellation. |
| **Credential provisioning** | Native root, server and client-side trust workflows, certificate generation and signing, credential import/export and renewal/rollover examples. |
| **Enterprise PKI integration** | Optional externally authorized root-signing model with X.509 certificate-chain validation and dedicated signing-provider interfaces, while retaining the independent QSTP root model. |
| **Reference applications** | Standalone root, client and server examples; authenticated echo, multi-client operation, request/response, file transfer, credential rollover and session-ratchet demonstrations. |
| **Integration and qualification** | SDK examples, wrapper tests, security and lifecycle tests, platform-specific build configurations, API documentation, integration guidance and deployment material. |

The **Root, Client and Server example applications are supplied with QSTPE**, not with this public repository. Files such as `QSTP/root.c`, `QSTP/client.c` and `QSTP/server.c` are **protocol library components**, not standalone example executables.

**For QSTPE capabilities, licensing arrangements and commercial integration inquiries, visit [the QSTP product page at QRCS Corporation](https://qrcscorp.ca/technology/qstp.html).** The commercial SDK is maintained in a separate private repository and is available through an appropriate QRCS license agreement.

## Technical documentation

The current technical publications are maintained on the QRCS corporate website rather than in this repository.

| Publication | Purpose |
|---|---|
| [**Technical Specification**](https://qrcscorp.ca/documents/specification/qstp_specification.pdf) | Protocol roles, cryptographic profiles, certificate formats, handshake, transport messages and implementation interfaces. |
| [**Formal Analysis**](https://qrcscorp.ca/documents/analysis/qstp_formal.pdf) | Security model, authenticated key-establishment arguments, channel protection and stated assumptions. |
| [**Executive Summary**](https://qrcscorp.ca/documents/summary/qstp_summary.pdf) | Architecture, applications and technical overview. |

SDK-specific API references, integration guides, example instructions and operational documentation are provided with the licensed QSTPE distribution.

## Protocol architecture

QSTP uses a **three-party, root-anchored trust model**, with the root authority operating independently of ordinary client–server sessions:

```text
                  Root Domain Security Server (offline authority)
                                   |
                         signs server credentials
                                   v
                         QSTP application server
                                   |
                    server certificate + ephemeral KEM key
                                   |
                                   v
                     QSTP client (trusted root key)
                           verifies server identity
                                   |
                       authenticated key establishment
                                   v
                     transcript-bound protected channel
```

The client verifies the server's root-authorized identity and the signature over its ephemeral key material. The peers complete an authenticated post-quantum key exchange, derive session keys from the shared secret and handshake transcript, and confirm the transcript before accepting application traffic. The root authority is **not an online participant** in every connection.

**Authentication boundary:** QSTP authenticates the **server to the client**. It does not provide client-certificate mutual authentication as part of the native handshake; client identity and access authorization belong to the integrating application or an additional authorized layer.

The normal trust mode uses a native QSTP root. An optional enterprise PKI mode allows externally authorized signing of the QSTP root, subject to the configured signing and verification policy. External PKI is not a prerequisite for independent QSTP operation.

### Handshake outline

| Step | Direction | Purpose |
|---|---|---|
| Connect Request | Client → Server | Initiate the selected protocol configuration and transcript. |
| Connect Response | Server → Client | Return authenticated ephemeral KEM public material. |
| Exchange Request | Client → Server | Encapsulate and transmit the KEM ciphertext. |
| Exchange Response | Server → Client | Confirm the handshake transcript. |
| Establish Verify | Client, local | Reject the connection if transcript confirmation fails. |

Traffic keys are bound to the established transcript using the QSC hash and key-derivation primitives. Application records are encrypted and authenticated, with sequence and record-boundary checks enforced by the native transport.

### Principal characteristics

- **Post-quantum key establishment:** ephemeral KEM material and root-authorized server signatures.
- **Fixed cryptographic profile:** no runtime cipher negotiation or classical-only fallback.
- **Authenticated transport:** bounded record framing, packet authentication, sequence checks and rejection of malformed or replayed records.
- **Session lifecycle:** controlled connection admission, orderly close, transport error handling and resource cleanup.
- **Key updates:** authenticated symmetric-key ratcheting and session-key lifecycle management.
- **Transport adaptation:** IPv4 and IPv6 support, listener management and callback-oriented native APIs.
- **Independent and PKI-backed trust:** self-signed native roots or explicitly authorized external-root workflows.

## Cryptographic configuration

QSTP uses the [QSC cryptographic library](https://github.com/QRCS-CORP/QSC) for cryptographic primitives, random generation, hashing, encoding and platform services. The active primitive selection is determined by the **compiled QSTP/QSC profile**, and peers must use compatible configurations.

| Function | Implementation options |
|---|---|
| Key encapsulation | Kyber / ML-KEM family; Classic McEliece in corresponding compile-time profiles. |
| Digital signatures | Dilithium / ML-DSA family; SPHINCS+ / SLH-DSA family where selected and supported by the matching QSC build. |
| Authenticated transport | **RCS**, the selected transport protection in this source revision. |
| Hash and key derivation | SHA-3 and cSHAKE family functions supplied by QSC, with sizes determined by the compiled profile. |
| External root authority | Optional X.509-validated signing credentials and explicit signing-policy enforcement. |

The default configuration in `QSTP/qstp.h` selects **Dilithium + Kyber with RCS transport**. Specific algorithm strengths are determined by the paired QSC configuration; names alone are not an interoperability guarantee. Classic McEliece is an additional post-quantum candidate mechanism, not a NIST FIPS-standardized KEM.

**Transport profile restriction:** Although earlier QSTP documentation described AES-256-GCM as an alternative, this source revision explicitly **disables the AES-GCM transport profile** pending per-record nonce/state handling. RCS is the supported transport profile here. Do not advertise AES-GCM as usable with this revision.

## Repository contents

```text
QSTP.sln                  Visual Studio solution: QSC, QSTP and QSTPTest
QSTP/                     Protocol library source, headers and VS project
Tests/                    Native test runner, transport, credential and PKI tests
README.md                 Public implementation overview
License.txt               QRCS-PREL license terms
```

The repository deliberately excludes the standalone Root, Client and Server example projects, SDK ABI and language bindings, and private SDK reference applications. These belong to **QSTPE**.

## Building the public implementation

### Windows / Visual Studio 2022

Place the QSTP and compatible QSC repositories side by side, matching the relative references in `QSTP.sln`:

```text
Projects/
├── QSC/
│   └── QSC/QSC.vcxproj
└── QSTP/
    ├── QSTP.sln
    ├── QSTP/QSTP.vcxproj
    └── Tests/QSTPTest.vcxproj
```

Open **`QSTP.sln`** in Visual Studio 2022. The solution contains the **QSC dependency**, **QSTP static library** and **QSTPTest console runner**. Build the matching configuration and target architecture. It does not contain the former Root/Server/Client application projects.

Ensure QSC and QSTP use compatible cryptographic settings, instruction-set options and runtime configurations. In particular, do not combine binaries compiled with incompatible ISA-dependent definitions or inconsistent QSC headers. Available Visual Studio targets are defined by the checked-in project files; actual platform support depends on qualification of each configuration.

### Linux and other supported toolchains

The native source is portable C using QSC services, but the uploaded public snapshot provides Visual Studio project files rather than a standalone, validated cross-platform CMake package. For a non-MSVC build, compile and link the same QSTP source with a compatible QSC build and matching profile, then run the native tests. Do not reuse an older build script that still targets removed Root/Client/Server executables.

## Native qualification tests

The public test project uses **one QSTPTest runner** and named, sequentially executed test suites. Its coverage includes error/status reporting, transport framing and lifecycle behavior, native credential provisioning, and optional offline PKI authorization.

In Visual Studio, build and run **QSTPTest**. The runner prints numbered `[PASS]` and `[FAIL]` results, places disposable test working files in the operating system's temporary location, and summarizes the selected suites. It does not require the private SDK binaries.

```text
QSTPTest
QSTPTest --pause
QSTPTest signer.der anchor.der signer-key.der wrong-key.der root.qrr proof.qrp
```

The six optional paths enable full offline PKI fixture qualification and must point to **test credentials**, not operational signing keys. `--pause` is for interactive console use; unattended test execution should not wait for keyboard input. Consult test results for the actual scope of each build and profile; a passing local test is not independent certification.

## Evaluation and licensing

The source and test material in this public repository is covered by the **Quantum Resistant Cryptographic Solutions Public Research and Evaluation License (QRCS-PREL), 2025–2026**, as set out in [License.txt](License.txt). It authorizes specified non-commercial research, evaluation, interoperability testing and cryptographic assessment. It does **not** authorize commercial integration, operational deployment, redistribution as part of a product or service, or production use without a separate written agreement with QRCS.

**QSTPE is the commercial integration path.** Information about SDK licensing, supported distributions and technical engagement is available at [QRCS QSTP](https://qrcscorp.ca/technology/qstp.html). Licensing inquiries can also be sent to [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca).

The public implementation is supplied under its stated research/evaluation terms. No FIPS 140-3 validation, government certification or independent product security certification is implied by the code, tests or protocol analysis.

*Quantum Resistant Cryptographic Solutions Corporation (QRCS), 2026. All rights reserved.*
