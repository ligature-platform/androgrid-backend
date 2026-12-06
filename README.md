<p align="center">
  <img src="docs/assets/androgrid-logo.svg" alt="AndroGrid Logo" width="160" height="160" />
</p>

# AndroGrid Control Plane

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](https://www.rust-lang.org)
[![Tokio](https://img.shields.io/badge/Runtime-Tokio%201.40-blueviolet.svg)](https://tokio.rs)
[![gRPC](https://img.shields.io/badge/RPC-Tonic%200.12-244c5a.svg)](https://github.com/hyperium/tonic)
[![Security](https://img.shields.io/badge/Security-TLS%201.3%20mTLS-brightgreen.svg)](https://github.com/rustls/rustls)

<p align="center">
  <img src="docs/assets/demo.gif" alt="AndroGrid Cluster Demonstration" width="850" />
</p>

The high-concurrency Rust control plane and task orchestrator for **AndroGrid**: a distributed edge-compute cluster that harnesses heterogeneous Android devices as worker compute nodes across local Wi-Fi and metered Cellular WAN connections.

---

## Ecosystem Architecture & Overview

AndroGrid connects three foundational pillars to transform idle consumer mobile hardware into a resilient, private edge-compute cluster:

1. **Host Control Plane (`androgrid-backend`):** High-concurrency task orchestrator coordinating monotonic fencing, dual assignment, and content-addressed bytecode delivery.
2. **Mobile Worker Client (`androgrid-android`):** Native Android worker service running sandboxed WASI workloads via Chicory (WASI Preview 1 in-process engine) with zero-keepalive cellular lifecycle.
3. **System Architecture Specification (`AG-SPEC-2026-V2`):** ISO/IEC/IEEE 29148 requirements traceability matrix defining all state machines, protocol contracts, and security boundaries.

For comprehensive architectural walkthroughs, visit the [Ecosystem Overview](docs/src/showcase/ecosystem.md), inspect the [ISO 29148 Traceability Matrix](docs/traceability_matrix.md), or review the [Control Plane Architecture Decision Records](docs/adr/ADR-001-mutual-tls-1.3-ecdsa-p256.md).

---

## Mobile Cluster Economics & Hardware Feasibility FAQ

Deploying cluster compute onto smartphones often raises valid concerns regarding hardware longevity and thermal impact:

- **Battery Longevity & Admission Gating:** Supported devices offer configurable charging limits (e.g. Android 14+ Battery Protection or OEM equivalents). AndroGrid enforces admission gating by rejecting tasks below 20% battery (`[REQ-OP-003]`).
- **Thermal Hysteresis Protection:** The worker defers new task launches if battery temperature exceeds 38 C or the OS reports `THERMAL_STATUS_SEVERE`. New launches resume once cooled to 35 C, eliminating start-stop thermal flapping while permitting in-flight tasks to finish within timeouts.
- **Energy Efficiency vs Raspberry Pi / x86:** ARM big.LITTLE mobile SoCs draw 2.5 W to 4.5 W under active compute, providing high performance-per-watt compared to 15 W to 35 W x86 Mini-PCs. Under cellular operation, client sockets terminate within 200 ms (`[NFR-POW-001]`) to avoid prolonging carrier RRC tail timers.
- **Hardware Reclamation:** Repurposes existing amortized drawer smartphones into private edge compute nodes with built-in battery backup (UPS), Wi-Fi 6, and hardware cryptographic accelerators.
- **Zero Inbound Ports (`[INV-001]`):** Worker devices never expose listening ports. All connections originate outbound over mutual TLS 1.3 (`[INV-002]`).

Read the complete empirical analysis in the [Mobile Economics & Battery FAQ](docs/src/showcase/economics_faq.md).

---

## Architecture Overview

The Host Control Plane coordinates task scheduling, speculative dual-assignment, monotonic fencing, and guarded state transitions:

- **Monotonic Attempt Fencing (`[INV-004]`):** Every dispatched task carries a monotonically increasing `run_attempt`. Submissions with stale attempt counters are atomically discarded with `TASK_ATTEMPT_STALE`, eliminating double-commit races.
- **Cellular Spot Preemption (`[INV-005]`):** Cellular tasks operate as speculative spot instances capped at 180 seconds. If an unmetered Wi-Fi worker connects, the task is dual-assigned with `run_attempt + 1`. The first node to commit wins.
- **Zero Inbound Mobile Ports (`[INV-001]`):** Mobile workers never bind or listen on server sockets. All network connections originate outbound from the worker nodes to the control plane.
- **Mutual TLS 1.3 (`[INV-002]`):** Full bidirectional cryptographic identity verification across all network interfaces using internal X.509 certificates.
- **Dual Transport Routing:** Supports persistent HTTP/2 declarative synchronization over local LAN and disconnected, zero-keepalive unary gRPC requests over Cloudflare Anycast ingress on cellular connections.

---

## Canonical gRPC Service Interface

The service definition (`androgrid.v1.AndroGridService`) provides two distinct interaction surfaces:

### 1. Wi-Fi Persistent Declarative Surface
- `RegisterNode`: Validates hardware capabilities and issues session tokens.
- `SyncNodeState`: Periodic 2.0-second state synchronization for active and completed tasks.

### 2. Cellular Disconnected Unary Surface (Zero-Keepalive)
- `ClaimCellularTask`: Unary task lease request (enforcing low-power RRC radio sleep).
- `SubmitCellularResult`: Atomic task result submission with attempt fencing.

### 3. Content-Addressed Artifact Distribution Engine
- `/artifacts/<sha256>.wasm`: Embedded HTTP static server serving cached WebAssembly bytecode modules.
- Sub-4KB Control Plane: Large WASM binaries are decoupled from unary gRPC payloads, preserving the 200 ms cellular radio sleep mandate (`[NFR-POW-001]`).
- Cryptographic Verification: Worker nodes verify SHA-256 hashes before executing bytecode in memory.

---

## Developer Toolchain & CLI Packaging

### Packaging Workloads (`androgrid-cli pack`)
Validate WebAssembly modules for WASI Preview 1 compatibility and generate deployment manifests:
```bash
androgrid-cli pack \
  --wasm ./workloads/wasi-starter/target/wasm32-wasip1/release/wasi_starter.wasm \
  --entrypoint _start \
  --output manifest.json
```

### Submitting Workloads (`androgrid-cli submit`)
Submit WebAssembly tasks directly to the orchestrator:
```bash
androgrid-cli submit \
  --wasm ./app.wasm \
  --timeout 60
```
The CLI automatically uploads the artifact to the orchestrator content-addressed storage, sets `artifact_sha256` and `artifact_url`, and dispatches sub-kilobyte gRPC control plane messages.

### Developer Starter Workload
See [workloads/wasi-starter](workloads/wasi-starter/README.md) for a complete starter project targeting `wasm32-wasip1`.

---

## Getting Started

For the current developer alpha, use the [native setup and verified downloads](docs/src/getting_started/alpha_start_here.md).

### Turnkey All-In-One Deployment (Zero-Config)

Deploy the entire AndroGrid control plane stack with a single container command without manual PKI generation, firewall rules, or configuration files:

```bash
# Launch with Docker
docker run -d --net=host -v androgrid-data:/data ghcr.io/ligature-platform/androgrid-all-in-one:latest

# Or launch with Podman (rootless)
podman run -d --net=host -v androgrid-data:/data:Z ghcr.io/ligature-platform/androgrid-all-in-one:latest
```

> [!WARNING]
> **Network Security Scope:** The turnkey container is scoped strictly to trusted local LANs. Do not run with `--net=host` on public-IP hosts without setting `ANDROGRID_WEB_LISTEN_ADDR=127.0.0.1:8080` or `ANDROGRID_ALLOW_PAIRING=false` to prevent unauthenticated onboarding over the Internet.

#### Turnkey Stack Capabilities:
- **Automatic PKI Initialization:** Detects the primary host LAN IP from kernel routing tables and automatically generates a NIST P-256 ECDSA TLS 1.3 Root CA and server fullchain (`[NFR-SEC-001]`, ADR-001) with the host LAN IP injected into Subject Alternative Names (SANs).
- **mDNS Zero-Config Discovery:** Automatically broadcasts DNS Service Discovery (`_androgrid._tcp.local.`) on port 50051 (5353/UDP), enabling Android worker nodes on the local Wi-Fi to automatically discover the orchestrator.
- **Embedded Operator Web UI (Port 8080):** Serves a real-time web dashboard at `http://<host_ip>:8080` displaying:
  - Real-time pairing QR code display (equivalent to `androgrid-cli pair`).
  - Connected worker node table (Node ID, SoC / ABI, RAM, Battery %, OS version, active tasks).
  - Direct download button and scannable QR code for the worker APK on GitHub Releases.
  - Live task submission status viewer and real-time SSE cluster event feed.
- **Operator Confirmation Gate:** Enforces interactive operator approval (via a 6-digit PIN printed to console or confirmed in the Web UI) before signing worker CSRs, preventing unauthorized mTLS certificate issuance across local networks.
- **Port Allocation Boundaries:**
  - `50051/tcp`: Primary gRPC TLS 1.3 mTLS control plane (`[INV-002]`)
  - `50052/tcp`: Content-addressed HTTP artifact distribution (`[REQ-OP-003]`)
  - `8080/tcp`: Operator Web UI and pairing dashboard (`[REQ-OP-001]`)
  - `5353/udp`: Multicast DNS (mDNS) responder (`[REQ-OP-001]`)

---

### Prerequisites (Source Build)
- **Rust Toolchain:** Version 1.82 or newer (`rustup default stable`)
- **Protocol Buffers Compiler:** `protoc` 3.25+ or `buf` CLI

### Building from Source
```bash
# Clone the repository
git clone https://github.com/ligature-platform/androgrid-backend.git
cd androgrid-backend

# Build release binary
cargo build --release

# Run unit and integration tests
cargo test
```

---

## Project Structure

```text
androgrid-backend/
├── proto/              # Canonical Protocol Buffer contracts
│   └── androgrid/v1/
│       └── orchestrator.proto
├── src/                # Control plane source code
│   ├── main.rs         # Application entry point
│   ├── artifact/       # Content-addressed storage & HTTP distribution server
│   ├── scheduler/      # Dual-assignment & monotonic fencing logic
│   ├── transport/      # Tonic gRPC services & TLS configuration
│   └── bin/            # Operator & developer CLI binaries
├── workloads/          # Canonical developer starter workloads
│   └── wasi-starter/   # wasm32-wasip1 starter project
├── tests/              # Acceptance and concurrency test suites
├── build.rs            # Tonic proto compilation build script
└── Cargo.toml          # Rust crate configuration
```

---

## Community and Governance

See [SUPPORT.md](SUPPORT.md) for alpha feedback and private security reporting.

We welcome contributions to AndroGrid! Please review our community guidelines:

- [CONTRIBUTING.md](CONTRIBUTING.md): Workflow guidelines, branch discipline, and testing mandates.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): Contributor Covenant v2.1 standards.
- [SECURITY.md](SECURITY.md): Responsible disclosure policy for security vulnerabilities.

---

## License

This project is licensed under the [MIT License](LICENSE).
