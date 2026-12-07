# ADR-004: Interactive Cluster Demo Assets & Hardware Feasibility FAQ

## Status
Accepted for the original demo and FAQ. The enrollment and charging notes below document the original showcase. For current instructions, use the [native enrollment guide](../getting_started/alpha_start_here.md) and the [OEM charging guidance](../showcase/economics_faq.md).

## Architectural Scope & Requirements
- **Feature Reference:** Issue #28
- **Traceability:** `[REQ-PUB-001]`, `[NFR-POW-001]`, `[ANTI-001]`
- **Standard:** ISO/IEC/IEEE 29148

---

## Context
Deploying distributed compute workloads across heterogeneous mobile devices introduces evaluation friction for systems engineers and operators. Without direct visual verification of cluster lifecycle mechanics and empirical answers to hardware feasibility questions (such as battery longevity, thermal throttling, and sandboxing boundaries), prospective operators face high uncertainty during technical evaluation.

Key engineering requirements:
1. **Visual Demonstration (`[REQ-PUB-001]`):** Provide a compact, end-to-end animated demonstration showing orchestrator startup, device enrollment, workload execution, and progress bars.
2. **Asset Size Bounds:** Media assets must not inflate repository clone sizes. The demo asset must stay strictly under 5 MB.
3. **Empirical Rationale:** The original FAQ discussed an 80% charging ceiling, 38 C / 35 C thermal hysteresis (`ThermalSafetyGuard`), 200 ms cellular socket teardown (`[NFR-POW-001]`), and zero keepalive (`[ANTI-001]`). An 80% ceiling is an optional OEM setting where available. Where supported, set the ceiling in the device's battery settings.
4. **Ecosystem Navigation:** Present a unified architectural map linking `androgrid-backend`, `androgrid-android`, and normative specification contracts (`AG-SPEC-2026-V2`).
5. **Typographic Standard:** Zero occurrences of Unicode em dashes (U+2014) or en dashes (U+2013).

---

## Decision
We implement an integrated documentation and visual feasibility subsystem within the public documentation portal and root repository assets:

1. **High-Resolution Animated Demonstration Asset (`docs/assets/demo.gif`):**
   - Programmatically generated using a headless PIL rendering engine (`tools/docs/generate_demo_gif.py`).
   - The original animation shows `podman compose up`, the obsolete `androgrid-cli nodes enroll --format qr` command, worker connection, and a parallel image tiling benchmark. Follow the current enrollment guide for dashboard pairing or use the authenticated `androgrid-cli pair` command.
   - Optimized with adaptive 128-color quantization to achieve sub-200 KB footprint (164 KB), well below the 5 MB upper bound.
2. **Empirical Hardware Feasibility FAQ (`docs/src/showcase/economics_faq.md`):**
   - Covers battery longevity (optional OEM charging limits and SEI layer mitigation), thermal hysteresis (38 C cutoff, 35 C resume), and comparative efficiency against Raspberry Pi and x86 hardware.
   - Highlights ARM big.LITTLE power efficiency (15-50 mW idle sleep vs 3-4W RPi idle) and built-in hardware peripherals (UPS battery, Wi-Fi 6, hardware crypto).
3. **Ecosystem Architecture & Navigation Portal (`docs/src/showcase/ecosystem.md`):**
   - Unifies the core pillars: Control Plane (`androgrid-backend`), Mobile Client (`androgrid-android`), and System Architecture Specification (`AG-SPEC-2026-V2`).
   - Embeds a Mermaid flowchart detailing component interactions and cross-links to the interactive Dokka API reference.
4. **Separation of Operational Blueprints:**
   - External promotional materials and forum drafts are maintained strictly within external operator notes, keeping public documentation focused exclusively on technical architecture, protocol contracts, and hardware feasibility.

---

## Consequences
- **Positive:**
  - Provides immediate cluster lifecycle observability with embedded visual demonstrations in root README files.
  - Equips developers and operators with empirical hardware data and verifiable safety invariants.
  - Keeps repository clone size minimal (< 200 KB for all media assets).
  - Maintains strict traceability to ISO 29148 requirements and AG-SPEC-2026-V2 invariants.
- **Trade-offs:**
  - Dynamic animated GIF generation must be rerun if CLI or dashboard interfaces evolve.
