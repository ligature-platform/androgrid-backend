# Current developer alpha

The [official Android alpha.7 release](https://github.com/ligature-platform/androgrid-android/releases/tag/v0.0.1-alpha.7) contains the ARM64 worker APK (version code 7), its checksum ledger and the signed AAB. For a sideload or a normal in-place update, use the APK. Verify its checksum and official signer before installing, then follow the [worker guide](https://ligature-platform.github.io/androgrid-android/worker-guide.html).

## Acquire the native companion

For a Windows x64 host, download the [backend and operator CLI archive](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/backend-cli-windows-x64-d74a01a.zip), [HTTP WASI module](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/http_benchmark.wasm), and [companion checksum ledger](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/COMPANION_SHA256SUMS.txt). Verify the checksums before extracting or running the files. The ZIP contains both Windows executables, its original README and MIT license. The module's [license notice](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/COMPANION_LICENSE.txt) is also available.

The archive comes from the native Windows job at [backend revision d74a01a](https://github.com/ligature-platform/androgrid-backend/tree/d74a01adec80921a25fb788326f65ad4b55b5ef1). The [workload source](https://github.com/ligature-platform/androgrid-backend/tree/d74a01adec80921a25fb788326f65ad4b55b5ef1/workloads/http-benchmark) was built with Rust 1.100.1 for WASI Preview 1. This module passed an offline check with a stubbed HTTP response. The earlier single-worker LAN result used a private development-signed worker and different workload bytes. The official APK, this module and container distributions have separate verification scope.

## Set up a host and worker

Extract the Windows ZIP into a fresh dedicated directory and save `http_benchmark.wasm` beside the executables. In a Bash-compatible shell there, set `LAN_IP` to the Windows host's LAN IPv4 address that the worker can reach. Use free ports on that host. This example binds gRPC to the chosen LAN address and keeps the operator UI and artifact listener on loopback.

```bash
(
  set -eu
  : "${LAN_IP:?Set LAN_IP to the LAN IPv4 address of the Windows host}"
  mkdir ./deploy
  mkdir ./deploy/state
  ./androgrid-cli.exe cert init --out ./deploy/pki --san "$LAN_IP"

  export ANDROGRID_LISTEN_ADDR="${LAN_IP}:50051"
  export ANDROGRID_CLUSTER_ENDPOINT="https://${LAN_IP}:50051"
  export ANDROGRID_ARTIFACT_LISTEN_ADDR=127.0.0.1:50052
  export ANDROGRID_ARTIFACT_DIR=./deploy/state/artifacts
  export ANDROGRID_WEB_LISTEN_ADDR=127.0.0.1:8080
  export ANDROGRID_ENABLE_WEB_UI=true
  export ANDROGRID_ENABLE_MDNS=false
  export ANDROGRID_ALLOW_PAIRING=true
  export ANDROGRID_CA_CERT_PATH=./deploy/pki/runtime/ca.crt
  export ANDROGRID_SERVER_CERT_PATH=./deploy/pki/runtime/server.crt
  export ANDROGRID_SERVER_KEY_PATH=./deploy/pki/runtime/server.key
  export ANDROGRID_CA_KEY_PATH=./deploy/pki/operator/ca.key
  export ANDROGRID_ADMISSION_DB=./deploy/state/admission.redb
  export ANDROGRID_WORKER_APK_URL=https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/androgrid-worker.apk
  ./androgrid-backend.exe --init-admission-db
)
```

If `deploy` already exists, the first `mkdir` stops the setup. On a later intentional restart, use the same TLS paths and database and omit `--init-admission-db`. See the [native LAN quickstart](quickstart.md#native-lan-path-and-fresh-state) for credential separation and fresh-state behavior.

1. Stop participation and verify idle before an in-place update. Check the installed package's signing lineage. If the worker registers after the update, keep using its saved credentials. The [worker guide](https://ligature-platform.github.io/androgrid-android/worker-guide.html) covers operator-authorized fresh enrollment if the saved identity still cannot register after endpoint and CA checks.
2. On the Windows host, open the [loopback operator UI](http://127.0.0.1:8080). For fresh enrollment, generate a short-lived pairing session and confirm it there using the operator PIN. Keep the PIN, token and credentials private. On the worker, enroll with the confirmed payload and start participation.
3. In a second shell in the extracted directory, set `CLUSTER_ENDPOINT` to the same `https://LAN_IP:50051` URL used for the backend. Verify the intended worker in the operator inventory:

   ```bash
   ./androgrid-cli.exe \
     --endpoint "$CLUSTER_ENDPOINT" \
     --ca-cert ./deploy/pki/runtime/ca.crt \
     --client-cert ./deploy/pki/operator/admin.crt \
     --client-key ./deploy/pki/operator/admin.key \
     nodes
   ```

## Run one bounded workload

Use the same operator endpoint and credentials as for pairing and inventory. Set `TASK_ID` to a fresh identifier, `TARGET_URL` to a reachable HTTPS URL you control or have permission to use, and `TARGET_HOST` to its exact hostname. Set `CLUSTER_ENDPOINT` to the selected operator TLS URL. This example uses the extracted Windows CLI in a Bash-compatible shell on the Windows host.

```bash
./androgrid-cli.exe \
  --endpoint "$CLUSTER_ENDPOINT" \
  --ca-cert ./deploy/pki/runtime/ca.crt \
  --client-cert ./deploy/pki/operator/admin.crt \
  --client-key ./deploy/pki/operator/admin.key \
  submit --task-id "$TASK_ID" --wasm ./http_benchmark.wasm --entrypoint _start \
  --timeout 15 --requires-unmetered --egress-policy allowlist \
  --allowed-hostnames "$TARGET_HOST" --max-egress-bytes 1048576 \
  --env "TARGET_URL=$TARGET_URL" --env METHOD=GET --env MAX_REQUESTS=1 \
  --env DURATION_SECS=1 --env BUFFER_SIZE=65536 --env "ANDROGRID_TASK_ID=$TASK_ID"
```

Use the same global connection flags and replace `submit` and its options with `status "$TASK_ID"`. Confirm the same task reaches `COMPLETED` with exit code 0, one HTTP 200, and zero reported errors.

For help, use the [alpha feedback form](https://github.com/ligature-platform/androgrid-backend/issues/new?template=alpha-feedback.yml). The [alpha.5 hardware guide](../testing/hardware_alpha_guide.md) preserves the earlier USB-assisted experiment.
