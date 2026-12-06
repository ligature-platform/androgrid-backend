# Quickstart Guide: Local Cluster Deployment

This guide provides a comprehensive, step-by-step walkthrough to deploy and verify an AndroGrid control plane cluster.

Traceability: `[REQ-OP-001]`, `[REQ-OP-004]`, `[INV-001]`, `[INV-002]`, `[ANTI-002]`, `[NFR-SEC-001]`.

---

## Native LAN path and fresh state

For a native backend, use the [current alpha downloads](alpha_start_here.md) to select the worker, backend, CLI, and first workload. Keep the backend's runtime CA certificate, server certificate and server key separate from the operator certificate and private key. Configure the reachable LAN endpoint and include its DNS name or IP address in the server certificate's SAN. During an authorized pairing session, the backend signing CA key remains host-only and is supplied only to the backend signing workflow.

On first launch against a deliberately new admission database, pass `--init-admission-db` to the backend, or set `ANDROGRID_INIT_ADMISSION_DB=1` for that initialization. Ordinary startup against missing state refuses to create a database. A missing database that you expected to exist needs investigation before initialization.

Create a short-lived pairing session in the operator dashboard and confirm it there using the operator PIN. The dashboard uses `POST /api/pair` followed by `POST /api/pair/confirm`. Enter only the confirmed payload in the worker and keep the PIN, token and credentials private. After enrollment, confirm the intended identity appears in the operator's `nodes` output before submitting work.

For the Windows companion, follow the [bounded native workload example](alpha_start_here.md#run-one-bounded-workload). The container options below are separate deployment paths.

## Deployment Pathways

AndroGrid supports two deployment pathways:
- **Option 1: Turnkey All-In-One Container (Recommended):** Instant zero-configuration deployment. Boots in seconds with auto-detected host IP, automated PKI, mDNS discovery, and embedded Web UI.
- **Option 2: Advanced Manual Deployment (Podman Compose & Custom PKI):** Modular multi-container architecture with custom PKI management and Cloudflare Anycast ingress.

---

## Option 1: Turnkey All-In-One Container (Instant Zero-Config)

Operators can launch the entire control plane with a single container run command:

```bash
# Launch with Docker (host networking required for mDNS 5353/UDP & host LAN detection)
docker run -d --net=host -v androgrid-data:/data ghcr.io/ligature-platform/androgrid-all-in-one:latest

# Or launch with Podman (rootless)
podman run -d --net=host -v androgrid-data:/data:Z ghcr.io/ligature-platform/androgrid-all-in-one:latest
```

> [!WARNING]
> **Network Security Scope:** The turnkey container binds the Operator Web UI strictly to loopback (`127.0.0.1:8080`) by default in accordance with `[INV-002]`. For remote or multi-host access across the LAN or WAN, operators must front the interface with a TLS reverse proxy (e.g. Nginx, Caddy), a Cloudflare Tunnel, or an SSH local port forward (`ssh -L 8080:127.0.0.1:8080 <host>`). Plaintext LAN pairing is rejected as an accepted architecture.

### Automated Turnkey Capabilities:
1. **Primary LAN IP Detection:** The container inspects host routing tables to resolve the primary LAN IP.
2. **Auto-PKI Initialization:** If `/data/pki/` is empty, it runs `androgrid-cli cert init --san <host_ip>` generating NIST P-256 ECDSA certificates with valid SAN attributes for mobile verification (`[NFR-SEC-001]`, ADR-001).
3. **mDNS Service Advertisement:** The orchestrator advertises `_androgrid._tcp.local.` on port 50051 via UDP 5353. Android devices on the local Wi-Fi detect the cluster automatically without entering IP addresses.
4. **Embedded Operator Web UI (Port 8080):** Access `http://127.0.0.1:8080` on the host machine (or via secure tunnel/TLS reverse proxy) to:
   - View the live pairing QR code to enroll Android devices with a single camera scan.
   - Monitor connected worker nodes in real time (SoC / ABI, RAM, Battery %, OS version, active tasks).
   - Download the worker APK directly to the device or scan the APK download QR code.
5. **Operator Confirmation Gate:** Turnkey enrollment requires operator authorization before minting mTLS client certificates. When an Android worker scans the pairing QR code, the orchestrator issues a pending token. The operator authorizes device enrollment by entering the 6-digit confirmation PIN (printed to the orchestrator console / container logs) into the Web UI dashboard or operator CLI, preventing unauthorized network-adjacent devices from minting certificates.

---

## Option 2: Advanced Manual Deployment (Podman Compose)

### Architectural Rationale: Why Podman?

AndroGrid standardizes on **Podman** (`podman compose`) over traditional Docker for all containerized control plane deployments.

### Key Security & Operational Benefits:
1. **Rootless by Default:** Podman runs entirely without root privileges or a background root daemon (`dockerd`). If a container process is compromised, the attacker has zero root permissions on the host system.
2. **Fork/Exec Model:** Each container runs directly as a child process of the invoking user, allowing granular audit logging, direct Linux cgroup v2 resource limits, and native `systemd` integration.
3. **SELinux Volume Relabeling (`:Z`):** Podman automatically applies private unshared SELinux security context labels to mounted PKI volumes, protecting certificates from access by unauthorized host processes.

---

## Prerequisites

Before starting, ensure the following utilities are installed on your host system:
- **Podman & Podman Compose:** Podman version 4.5+ with `podman-compose` or `podman compose` provider.
- **Rust toolchain:** Use the version required by the selected checkout's `Cargo.toml` when building from source.
- **OpenSSL:** Version 1.1.1 or 3.0+ for generating cryptographic X.509 v3 certificates.
- **Bash Shell:** Linux, macOS, or WSL2 / Git Bash on Windows.

---

## Step 1: Generate Internal Cluster PKI Certificates

All cluster communications strictly enforce Mutual TLS 1.3 (`[INV-002]`, `[NFR-SEC-001]`). Build and run `androgrid-cli cert init` to generate the pure-Rust ECDSA P-256 PKI hierarchy without any external `openssl` or `bash` dependency:

```bash
# Navigate to the backend repository root
cd androgrid-backend

# Build the CLI binary
cargo build --bin androgrid-cli --release

# Set LAN_HOST_OR_IP to the DNS name or LAN IP that the worker will use.
# Generate the split runtime/operator PKI hierarchy.
./target/release/androgrid-cli cert init --out ./deploy/pki --san "$LAN_HOST_OR_IP"
```

### Parameter Breakdown & Architectural Significance

| Option | Value in Example | Description & Cryptographic Purpose |
| :--- | :--- | :--- |
| `--out <DIR>` | `./deploy/pki` | **Target Output Directory:** Creates `runtime/` (mounted read-only into the orchestrator container) and `operator/` (kept host-only). |
| `--san <HOST_OR_IP>` | `localhost` | **Additional SAN (Subject Alternative Name):** Repeatable flag extending the default loopback/emulator SANs (`localhost`, `127.0.0.1`, `::1`, `10.0.2.2`, `host.docker.internal`). Pass `--no-default-sans` in production to strip dev defaults. |
| `--ca-days <DAYS>` | `1825` | **Root CA Validity:** Lifetime of `ca.crt` in days (default 5 years). |
| `--days <DAYS>` | `365` | **Leaf Validity:** Lifetime of `server.crt` and `admin.crt` in days (default 1 year). |

### Generated Cryptographic Assets

```text
deploy/pki/
|-- runtime/
|   |-- ca.crt      # Internal Root CA certificate (sole trust anchor)
|   |-- server.crt  # Orchestrator server fullchain (leaf + Root CA)
|   `-- server.key  # Orchestrator server private key (0600)
`-- operator/
    |-- ca.key      # Root CA private key (kept on host; only mounted via pairing override)
    |-- admin.crt   # Operator Admin client certificate (OU=Control Plane)
    `-- admin.key   # Operator Admin private key (0600, host-only)
```

> [!NOTE]
> **Docker vs. Podman File Permissions (`UID 10001`):** Rootless Podman (`deploy/podman-compose.yml`) uses `userns_mode: "keep-id:uid=10001,gid=10001"`, so host-owned `0600` keys work directly. For rootful Docker (`deploy/docker-compose.yml`), stage `deploy/pki/runtime/server.key` (and `ca.key` if enabling online QR pairing via `deploy/docker-compose.pairing.yml`) with `install -m 0600 -o 10001` so container user `androgrid` (`UID 10001`) can read it.

<div class="callout callout-tip">
  <strong>Cryptographic Curve Selection:</strong> All keys utilize NIST curve <code>prime256v1</code> (P-256 ECDSA). P-256 provides 128-bit cryptographic security equivalent to 3072-bit RSA while reducing key size by 85%, accelerating mobile TLS handshakes, and saving battery on worker devices.
</div>

---

## Step 2: Launch the Control Plane via Podman Compose

Launch the orchestrator container using Podman Compose:

```bash
cd deploy
podman compose up -d --build
```

*(Note: If using standalone `podman-compose`, execute `podman-compose up -d`)*

### Container Blueprint Breakdown (`deploy/podman-compose.yml`)

Here is what happens during initialization:
- **`build.dockerfile: Containerfile`:** Compiles `androgrid-backend` inside a multi-stage Debian Bookworm container using the Rust image declared by the selected Containerfile, dropping all root privileges and running as unprivileged user `androgrid` (UID 10001).
- **`ports: ["50051:50051"]`:** Binds the gRPC transport port to host port `50051`.
- **`ANDROGRID_LISTEN_ADDR=0.0.0.0:50051`:** Instructs Tonic to bind to all network interfaces inside the container namespace.
- **`ANDROGRID_CA_CERT_PATH=/etc/androgrid/pki/ca.crt`:** Configures client authentication trust store. The dual-plane listener permits bootstrap enrollment without an existing worker certificate. Authenticated worker and operator RPCs still enforce their own client identity requirements.
- **`ANDROGRID_HEARTBEAT_SECS=2`:** Sets the Wi-Fi declarative state sync heartbeat window to 2.0 seconds (`[REQ-OP-002]`).
- **`ANDROGRID_LEASE_TIMEOUT_SECS=10`:** Marks worker nodes as disconnected if heartbeats lapse beyond 10 seconds.
- **`volumes: ["./pki/runtime:/etc/androgrid/pki:ro,Z"]`:** Mounts only the runtime certificates as read-only (`:ro`) with private SELinux volume relabeling (`:Z`), keeping `operator/admin.key` and `operator/ca.key` off the container. (Pass `-f docker-compose.yml -f docker-compose.pairing.yml` when enabling online QR enrollment.)

### Verifying Container Health

```bash
podman ps
```

Expected output:
```text
CONTAINER ID  IMAGE                              COMMAND               STATUS                PORTS                    NAMES
8b3a7df194c0  localhost/deploy_orchestrator:latest  /usr/local/bin/an...  Up 12 seconds (healthy)  0.0.0.0:50051->50051/tcp  androgrid-orchestrator
```

The healthcheck command (`nc -z 127.0.0.1 50051`) verifies that the gRPC TLS port is listening and accepting socket handshakes.

---

## Step 3: Build and Test Operator CLI (`androgrid-cli`)

Compile the high-performance operator management binary from source:

```bash
cargo build --bin androgrid-cli --release
```

The resulting binary is located at `./target/release/androgrid-cli`.

### Query Registered Worker Nodes

Execute the `nodes` subcommand to inspect the cluster inventory:

```bash
./target/release/androgrid-cli \
  --endpoint https://127.0.0.1:50051 \
  --ca-cert ./deploy/pki/runtime/ca.crt \
  --client-cert ./deploy/pki/operator/admin.crt \
  --client-key ./deploy/pki/operator/admin.key \
  nodes
```

#### Detailed Flag Breakdown:
- `--endpoint https://127.0.0.1:50051`: Specifies the HTTPS/gRPC URL of the control plane orchestrator.
- `--ca-cert ./deploy/pki/runtime/ca.crt`: Supplies the internal Root CA certificate to validate the server certificate.
- `--client-cert ./deploy/pki/operator/admin.crt`: Supplies the operator client certificate (`OU=Control Plane`) to authenticate against `AdminService`.
- `--client-key ./deploy/pki/operator/admin.key`: Supplies the operator private key for TLS 1.3 client proof of possession.
- `nodes`: The command to list all registered worker nodes.

#### Expected Output:
```text
Registered Worker Nodes (0):
--------------------------------------------------------------------------------
(No mobile worker nodes currently registered. Start an Android client to connect.)
```

---

## Step 4: Package and Submit a WebAssembly Compute Workload

AndroGrid decouples large bytecode modules from unary control plane messages by indexing bytecode via content-addressed storage (`[NFR-PERF-001]`, `[NFR-POW-001]`).

### Packaging the Workload (`androgrid-cli pack`)

Validate the starter WASI module for WASI Preview 1 compatibility:

```bash
./target/release/androgrid-cli pack \
  --wasm ./workloads/wasi-starter/target/wasm32-wasip1/release/wasi_starter.wasm \
  --entrypoint _start \
  --output manifest.json
```

#### Argument Explanations:
- `--wasm <PATH>`: The path to the compiled WebAssembly bytecode binary (`.wasm`).
- `--entrypoint _start`: The exported entrypoint symbol executed inside the WASI runtime.
- `--output manifest.json`: Generates an ISO 29148 compliant deployment manifest containing the SHA-256 digest and engine requirements.

### Submitting the Workload (`androgrid-cli submit`)

Submit the task to the cluster queue:

```bash
./target/release/androgrid-cli \
  --endpoint https://127.0.0.1:50051 \
  --ca-cert ./deploy/pki/runtime/ca.crt \
  --client-cert ./deploy/pki/operator/admin.crt \
  --client-key ./deploy/pki/operator/admin.key \
  submit \
  --wasm ./workloads/wasi-starter/target/wasm32-wasip1/release/wasi_starter.wasm \
  --timeout 30 \
  --env MATRIX_DIM=256
```

#### What Happens Under the Hood:
1. **SHA-256 Digesting:** The CLI computes the cryptographic SHA-256 checksum of the WASM bytecode.
2. **Content-Addressed Registration:** The bytecode is uploaded to the orchestrator artifact store via `AdminService.UploadArtifact`.
3. **Decoupled Task Dispatch:** The CLI dispatches a lightweight `SubmitTaskRequest` (under 1 KB) referencing `artifact_sha256`. Workers retrieve the verified bytecode via `AndroGridService.FetchArtifact` over the same authenticated mTLS 1.3 channel (`50051`), preserving sub-4KB leases and baseband radio sleep deadlines (`[NFR-POW-001]`).

Output:
```text
[+] Bytecode artifact uploaded to content-addressed storage
    SHA-256: 3c79a8bc43f55de17e88ef22ad71e860951a8bc4953c52e42efaa7be04294d1a
    URL:     https://127.0.0.1:50051/artifacts/3c79a8bc43f55de17e88ef22ad71e860951a8bc4953c52e42efaa7be04294d1a.wasm
[+] Task successfully enqueued
    Task ID: task_7e8b91c2_f024_4b89_8d11_0234a9b51e44
```

---

## Step 5: Track Task Lifecycle and Query Results (`status`)

Query the task execution state using the returned `Task ID`:

```bash
./target/release/androgrid-cli \
  --endpoint https://127.0.0.1:50051 \
  --ca-cert ./deploy/pki/runtime/ca.crt \
  --client-cert ./deploy/pki/operator/admin.crt \
  --client-key ./deploy/pki/operator/admin.key \
  status task_7e8b91c2_f024_4b89_8d11_0234a9b51e44
```

### Response Field Descriptions

| Output Field | Meaning & Operational Context |
| :--- | :--- |
| `Task ID` | Canonical UUID identifying the compute task. |
| `State` | Current lifecycle state (`TASK_STATE_PENDING`, `LEASED`, `RUNNING`, `COMPLETED`, `FAILED`). |
| `Active Attempt` | Monotonic run attempt counter (`run_attempt`) protecting against stale double-commits (`[INV-004]`). |
| `Exit Code` | Process exit code (`0` for success, non-zero for runtime errors). |
| `Execution Time` | Duration spent executing the WebAssembly bytecode on the worker device in milliseconds. |
| `Stdout` | Standard output stream emitted by the WASI compute workload. |
| `Stderr` | Standard error diagnostic stream. |

---

## Summary of Next Steps

- Explore the [Operator Manual](operator/cli_manual.html) for advanced CLI configurations and JSON automation pipelines.
- Read the [Cloudflare Ingress Guide](ingress/cloudflare_tunnel.html) to expose your local Podman orchestrator to remote cellular workers without port-forwarding rules.
- Review [Security Architecture](security/architecture.html) to understand mTLS 1.3 handshakes and cellular radio sleep mechanisms.
