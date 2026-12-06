# Current developer alpha

The [official Android alpha.7 release](https://github.com/ligature-platform/androgrid-android/releases/tag/v0.0.1-alpha.7) contains the ARM64 worker APK (version code 7), its checksum ledger and the signed AAB. For a sideload or a normal in-place update, use the APK. Verify its checksum and official signer before installing, then follow the [worker guide](https://ligature-platform.github.io/androgrid-android/worker-guide.html).

## Acquire the native companion

For a Windows x64 host, download the [backend and operator CLI archive](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/backend-cli-windows-x64-d74a01a.zip), [HTTP WASI module](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/http_benchmark.wasm), and [companion checksum ledger](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/COMPANION_SHA256SUMS.txt). Verify the checksums before extracting or running the files. The ZIP contains both Windows executables, its original README and MIT license. The module's [license notice](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/COMPANION_LICENSE.txt) is also available.

The archive comes from the native Windows job at [backend revision d74a01a](https://github.com/ligature-platform/androgrid-backend/tree/d74a01adec80921a25fb788326f65ad4b55b5ef1). The [workload source](https://github.com/ligature-platform/androgrid-backend/tree/d74a01adec80921a25fb788326f65ad4b55b5ef1/workloads/http-benchmark) was built with Rust 1.100.1 for WASI Preview 1. This module passed an offline check with a stubbed HTTP response. The earlier single-worker LAN result used a private development-signed worker and different workload bytes. The official APK, this module and container distributions have separate verification scope.

## Set up a host and worker

1. Use the [native LAN quickstart](quickstart.md#native-lan-path-and-fresh-state) with the Windows executables. Set the backend's `ANDROGRID_WORKER_APK_URL` to the [explicit alpha.7 APK URL](https://github.com/ligature-platform/androgrid-android/releases/download/v0.0.1-alpha.7/androgrid-worker.apk) so the operator pairing screen uses the same download. Give the worker a reachable TLS endpoint that matches the server certificate. Initialize admission storage only when creating new state.
2. Stop participation and verify idle before an in-place update. Check the installed package's signing lineage. If the worker registers after the update, keep using its saved credentials. The [worker guide](https://ligature-platform.github.io/androgrid-android/worker-guide.html) covers operator-authorized fresh enrollment if the saved identity still cannot register after endpoint and CA checks.
3. Generate and confirm a short-lived pairing session on the operator side for fresh enrollment. Keep the PIN, token and credentials private. Verify the intended worker appears in the operator inventory.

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
