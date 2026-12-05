# Summary

- [Introduction](README.md)
- [Current developer alpha](getting_started/alpha_start_here.md)
- [System Architecture](architecture/system_overview.md)
- [ISO 29148 Traceability Matrix](traceability_matrix.md)
- [Getting Started & Quickstart](getting_started/quickstart.md)
- [Workload Developer Guide: Compiling to WASI](workloads/compilation_guide.md)
  - [Tutorial: Running Your First Parallel Cluster Benchmark](workloads/image_benchmark_tutorial.md)
  - [Distributed HTTP/HTTPS Load Testing Guide](workloads/distributed_load_testing.md)
- [Operator Manual & CLI Reference](operator/cli_manual.md)
- [Security & PKI Architecture](security/architecture.md)
- [Cloudflare Ingress Deployment Guide](ingress/cloudflare_tunnel.md)
- [Protobuf gRPC API Specification](api/protobuf.md)
- [Control Plane Architecture Decision Records](adr/ADR-001-mutual-tls-1.3-ecdsa-p256.md)
  - [ADR-001: Mutual TLS 1.3 with ECDSA P-256](adr/ADR-001-mutual-tls-1.3-ecdsa-p256.md)
  - [ADR-002: Dual-Route Protocol Demarcation](adr/ADR-002-dual-route-protocol-demarcation.md)
  - [ADR-003: Monotonic Attempt Fencing and Lock-Free CAS Consensus](adr/ADR-003-monotonic-attempt-fencing-cas.md)
  - [ADR-004: Speculative Preemption and Dual-Assignment](adr/ADR-004-speculative-preemption-dual-assignment.md)
  - [ADR-005: Interface Segregation Principle for AdminService vs AndroGridService](adr/ADR-005-interface-segregation-admin-vs-worker.md)
  - [ADR-006: TaskGroup Workload Abstraction and Atomic Epoch Replacement](adr/ADR-006-task-group-epoch-replacement.md)
  - [ADR-007: NodeGroup Partitioning and Targeted Fleet Operations](adr/ADR-007-node-group-partitioning.md)
  - [ADR-008: Unified Dual-Plane mTLS Blob Distribution](adr/ADR-008-dual-plane-mtls-blob-distribution.md)
  - [ADR-009: Android KeyStore Hardware Attestation Chain Verification](adr/ADR-009-keystore-hardware-attestation-verification.md)
  - [ADR-010: Declarative Over-the-Air OTA Node Upgrades and Version Synchronization](adr/ADR-010-declarative-ota-node-upgrades.md)
  - [ADR-011: Controlled Outbound Network Access for Sandboxed Workloads](adr/ADR-011-controlled-wasm-outbound-network-access.md)
  - [ADR-012: Operator Pairing Confirmation Gate and Web UI Transport Boundary](adr/ADR-012-operator-pairing-confirmation-gate.md)
- [Feature Architecture Decision Records](adr/ADR-001-documentation-portal.md)
  - [ADR-001: Documentation Portal](adr/ADR-001-documentation-portal.md)
  - [ADR-002: Release Automation](adr/ADR-002-release-automation.md)
  - [ADR-003: Distributed Image Benchmark Hero Workload](adr/ADR-003-distributed-image-benchmark.md)
  - [ADR-004: Interactive Cluster Demo Assets and Hardware Feasibility FAQ](adr/ADR-004-community-showcase-and-demo-assets.md)

# Cluster Feasibility & Ecosystem Architecture

- [Ecosystem Architecture & Navigation](showcase/ecosystem.md)
- [Mobile Cluster Economics & Battery FAQ](showcase/economics_faq.md)

# Mobile Worker Client

- [Android Worker Onboarding Guide](android/worker_guide.md)
- [Android Client Architecture](android/architecture.md)

# Alpha Testing & Hardware Verification

- [Hardware Alpha Testing Guide - v0.0.1-alpha.5](testing/hardware_alpha_guide.md)
  - [Offline PKI & Hardware E2E Test Case](testing/cert_e2e_verification.md)
  - [OTA Hardware Verification Spike Report - v0.0.1-alpha.4](testing/ota_hardware_spike_report.md)
  - [WASM Network Egress Technical Spike Report](testing/wasm_network_egress_spike_report.md)
