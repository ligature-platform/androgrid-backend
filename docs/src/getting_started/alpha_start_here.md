# Current developer alpha

The intended Android update is 0.0.1-alpha.7, version code 7. The official artifact, checksum and supported backend distribution mapping are pending qualification. Use the [official Android release listing](https://github.com/ligature-platform/androgrid-android/releases) for already published artifacts.

## Prepare a host and worker

1. Use the [native LAN quickstart](quickstart.md#native-lan-path-and-fresh-state) for the selected backend. Give the worker a reachable endpoint that matches the server certificate. Initialize admission storage explicitly only when creating new state.
2. Inspect the exact Android APK's version, checksum and signing lineage. Stop participation and verify idle before a compatible in-place update. A development-signed package cannot replace the official APK in place.
3. Use the [Android worker guide](https://ligature-platform.github.io/androgrid-android/worker-guide.html) for fresh enrollment. Generate and confirm the short-lived pairing session on the operator side. Keep the PIN and token private. Existing enrollment keys are not migrated by an APK update.
4. Confirm the intended worker is registered in the operator inventory before submitting a task. Start with a bounded workload and verify its terminal result.

A private single-Pixel LAN check completed fresh enrollment, registration and one WASI GET with one HTTP 200 and zero reported errors. This establishes the outcome for that private candidate. It does not qualify the official alpha.7 artifact or container distribution.

The [alpha.5 hardware guide](../testing/hardware_alpha_guide.md) preserves the earlier USB-assisted experiment.
