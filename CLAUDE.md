# CLAUDE.md

meowz-android is the Android client fork of meow-android. meowz is the separate kernel project. Product names, APK names, and release links refer to this Android repository.

## Build Commands

```bash
# Build debug APK (arm64 only, release Rust for smaller .so)
export JAVA_HOME=/path/to/jdk  # 17–25
./gradlew :mobile:assembleDebug -PTARGET_ABI=arm64 -PCARGO_PROFILE=release

# Build all ABIs
./gradlew :mobile:assembleDebug -PCARGO_PROFILE=release

# Build Rust only (faster iteration on native code)
./gradlew :core:cargoBuildArm64 -PCARGO_PROFILE=release

# Clean (includes cargo clean)
./gradlew clean

# E2E test (requires ssserver, Android emulator or device, adb)
# Env vars: EMULATOR, ADB, AVD, APK, SSSERVER, PKG, MAIN_ACTIVITY,
#   SS_HOST_FROM_EMU, SUB_PORT, SKIP_EMULATOR_BOOT, TUN_WAIT_SECS
./test-e2e.sh

# Run with existing emulator
SKIP_EMULATOR_BOOT=true ./test-e2e.sh

# Run on a physical device on the same LAN — SS_HOST_FROM_EMU is how the
# device reaches the host's ssserver/sub server (10.0.2.2 = emulator NAT
# default, host's LAN IP on a physical device). ANDROID_SERIAL selects the
# device when several are attached.
SKIP_EMULATOR_BOOT=true SS_HOST_FROM_EMU=<host-LAN-IP> ./test-e2e.sh
```

**JDK 17–25.** CI uses 17. Gradle 8.14 could not start on JDK 25 — that was the old "JDK 25 breaks Kotlin" — but Gradle 9.1+ runs on it. Set `JAVA_HOME` explicitly.

Gradle is pinned to 9.4.1, the newest release whose compatibility matrix still tests AGP 8.13 (9.5+ only tests AGP 9). Gradle 9 needs rust-android-gradle ≥ 0.10.0, because 0.9.6 calls `AbstractCopyTask.setFileMode`, which Gradle 9 removed.

## Lint Commands

**You MUST run the relevant lint commands before considering any code change complete.** Fix all lint errors before committing.

```bash
# Android lint (Kotlin)
./gradlew :mobile:lintDebug -PTARGET_ABI=arm64 -PCARGO_PROFILE=release

# Rust clippy (from repo root)
./gradlew :core:prepareMeowzAndroidBundle
cd core/src/main/rust/meowz-android-ffi && cargo clippy -- -D warnings && cd -

# Rust format check
cd core/src/main/rust/meowz-android-ffi && cargo fmt --check && cd -

# Unit tests (engine API client + string parity across every locale)
./gradlew :core:testDebugUnitTest :mobile:testDebugUnitTest
```

Run Android lint and the unit tests after Kotlin changes, clippy/rustfmt after Rust changes.

## Releases

GitHub Actions builds `meowz-android-<tag>-full-arm64-v8a.apk` and `meowz-android-<tag>-full-universal.apk` from a version-matching tag. The tagged commit must be in `main` history and pass Lint, Tests, E2E Tests and Android Full bundle on `main`. The release draft includes `SHA256SUMS` and `build-info.json`. Update `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt` with each release. A workflow dispatch on `main` produces signed artifacts for review. Regular build CI produces a test-signed ARM64 APK named `meowz-android-<commit>-full-arm64-v8a-test.apk`.

Configure the fork's `release` environment with `RELEASE_KEYSTORE_BASE64`, `RELEASE_KEYSTORE_PASSWORD`, and `RELEASE_KEY_PASSWORD` as secrets, and `RELEASE_KEY_ALIAS` and `RELEASE_CERT_SHA256` as variables. Signing runs separately from Gradle and Cargo. The signing script verifies the APK certificate against the configured fingerprint. Reuse the existing fork key when shipping an update to already-installed copies. See [fastlane/README.md](fastlane/README.md) for the Play bundle.

The source namespace is `io.github.bryanheby.meowz.android`. The Full Android application ID, existing database filenames, and subscription link schemes carry installation and data compatibility.

## Architecture

Three-layer stack: **Compose UI → Kotlin VPN Service → Rust FFI**

```
Compose (Kotlin)                  ViewModels ← StateFlow ← VpnStateRepository
    ↕ direct calls                                          (AIDL callbacks)
Kotlin (Android)                  MeowzAndroidApi (OkHttp) → authenticated loopback
    ↕ JNI
Rust (libmeowz_android_ffi.so)   JNI and Android callbacks
    ↓ MeowZ C ABI
MeowZ (libmeowz_ffi.so)         Engine, controllers, DNS, TUN and ZeroTier
```

Compose, ViewModels, and repositories run in the app process. The VPN service and native engine run in `:vpn`. AIDL carries service state and traffic counters. The app reads and controls the engine over an authenticated private loopback controller.

### Rust FFI (`core/src/main/rust/meowz-android-ffi/`)

- **lib.rs** controls the engine and attachment handles through the published C ABI. It retains Android callback references through the stop acknowledgement.
- **host.rs** calls `VpnService.protect`, connection-owner lookup and physical-network DNS from native callback threads.
- **profile.rs** and **dns_override.rs** prepare the runtime YAML. **live_dns.rs** prepares and commits DNS candidates through MeowZ and persists the preference in the C ABI's commit callback.
- **overlay.rs** uses the Full release's ZeroTier table. **overlay/direct.rs** handles protected Android direct egress for traffic explicitly assigned to that path.
- **history.rs** reads the engine's logbook and ledger through the release ABI. **probe_ffi.rs** runs and cancels MeowZ runtime probes.

### Kotlin Core (`core/src/main/java/io/github/bryanheby/meowz/android/`)

- **bg/BaseService.kt**: State machine (Idle→Connecting→Connected→Stopping→Stopped) with AIDL binder, RemoteCallbackList for traffic callbacks. Ported from shadowsocks-android.
- **bg/VpnService.kt**: Creates TUN interface (172.19.0.1/30, MTU 1500, route 0.0.0.0/0; plus fdfe:dcba:9876::1/126 and ::/0 unless the profile sets `ipv6: false`, read via `nativeTunIpv6` — mihomo also drops the TUN's IPv6 address then, and Android blocks IPv6 for the covered apps). Passes TUN fd + `this` (VpnService) to Rust via JNI. DNS goes to 172.19.0.2 through the MeowZ TUN attachment. Underlying network: none declared on API 29+, so Android keeps the VPN on the default network and its capabilities (a declared one is what `getActiveNetworkInfo` answers the VPN'd apps with, even once it is gone: apps went offline after a Wi-Fi switch); below 29 a `DefaultNetwork` keeps `setUnderlyingNetworks` on the best physical network. `NetworkChangeRecorder` records the networks up, the declaration and what apps are told as `network.change` logbook entries.
- **bg/ServiceNotification.kt**: The foreground-service notification (type `systemExempted` on API 34+, which Android grants VPN apps holding consent): profile name, live ↑/↓ speed from the FFI byte counters (1 s ticks, only while the screen is on), Stop (`Action.CLOSE`), tap opens the app. Callers start the service with `startForegroundService` (`VpnService.start`), so `onStartCommand` posts it before any early return; a restart (`stopRunner(true)`) keeps it, and the foreground, up.
- **boot/** (in `:mobile`): Settings' "Start on boot". The setting is `BootReceiver`'s component state (manifest `enabled="false"`, `StartOnBoot` flips it with `DONT_KILL_APP`), so with it off a boot never wakes the app. The receiver runs in `:vpn` like the QS tile, takes only `BOOT_COMPLETED` (after the first unlock: Room is in credential-encrypted storage) and starts the Home switch's way (`VpnService.start`), so the selected profile, route mode, selector picks, per-app routing and Built-in DNS all apply. Without VPN consent (another VPN app took it), or if Android refuses the start, it posts a notification whose tap finishes the start in `TileConnectActivity`; with no profile selected it does nothing.
- **bg/MeowzAndroidInstance.kt** writes the runtime config and starts the engine with the Home route-mode override, the effective DNS preference and the profile ID. It mints separate credentials for the private app controller and the dashboard fallback. **bg/BaseService.kt** preflights the selected profile's DNS before a restart and restores the previous profile and DNS if startup rejects the candidate DNS.
- **bg/DefaultNetwork.kt**: follows the best non-VPN network, the one the engine's sockets go out on (`registerBestMatchingNetworkCallback` on API 31+, `requestNetwork` on 28-30, the default-network callback below; shadowsocks-android's registration), reporting only a change of network. `MeowzAndroidInstance` runs one per engine start: on a switch it calls `nativeResetOutboundForRun`, which tears down the engine's TCP/UDP, pooled DNS connections and pooled proxy sessions (`Tunnel::flush_for_outbound_interface_change`, as FlClash resets on a switch) and records a `network.change`.
- **bg/NetworkTraffic.kt**: the Statistics screen's per-network split. `NetworkTrafficMeter` charges the engine's byte totals gained since the last change to the network in use meanwhile (bytes counted with none go to the next one). `MeowzAndroidInstance` runs one per engine start and the binder's `getSessionStats` returns its start time and Wi-Fi/Ethernet, cellular and other totals.
- **core/MeowzAndroidCore.kt**: JNI bridge object. `System.loadLibrary("meowz_android_ffi")`.
- **database/**: Room database with `ClashProfile` entity (id, name, url, yamlContent, selected, lastUpdated, tx, rx).
  A profile with a `url` is a subscription, and its config is read-only, as on Surge: it
  belongs to the provider and every download replaces it. `ProfileDao.updateYamlContent`
  only writes local profiles (`url = ''`: file imports and copies), so editing a
  subscription means `ProfileRepository.duplicate`, which makes a local copy.

### Engine API client (`core/src/main/java/io/github/bryanheby/meowz/android/api/`)

- **MeowzAndroidApi.kt**: OkHttp + kotlinx-serialization client for the embedded engine's
  Clash-compatible controller (started by `MeowzAndroidInstance`).
  Proxies/groups, delay probes, rules, rule providers (`updateRuleProvider` gets its
  own 90 s read timeout: the engine answers only after the download), connections,
  configs, per-proxy traffic (`proxyTraffic`, `GET /statistics`; null on an engine
  without it), and the `/logs` websocket (500ms→30s reconnect ramp). Every call,
  the websocket handshake included, uses the app-only loopback port and
  per-run capability in the VPN service's atomic Binder snapshot. The built-in
  dashboard stays at `127.0.0.1:9090` and uses the profile's `secret:` or a
  separately minted fallback.
- **MeowzAndroidApiModels.kt**: `/proxies` is a heterogeneous map discriminated by a field
  *value*, so it is parsed by hand; `ProxyHistory.time` accepts both the Go string
  and Rust `SystemTime` encodings.

### State layer (`core/src/main/java/io/github/bryanheby/meowz/android/{vpn,repo}/`)

- **vpn/VpnStateRepository.kt**: AIDL callbacks → `StateFlow`. Bound per-Activity.
- **vpn/DailyTrafficRecorder.kt**, **vpn/SpeedSampleStore.kt**: per-day totals and
  the rolling speed window. Both process-scoped so tab switches don't reset them.
- **repo/**: profiles/subscriptions, per-app proxy, traffic history, config validation.
- **subscription/**: `SubscriptionService` downloads configs; `AutoUpdateSchedule` decides
  when a URL subscription is due. `SubscriptionUpdateWorker` (in `:mobile`) is one hourly,
  network-constrained unique periodic WorkManager job, enqueued from `App.onCreate` in the UI
  process only (WorkManager is never initialised in `:vpn`), that refreshes due profiles
  through `ProfileRepository.refresh` — the manual refresh path. Store a download with
  `ProfileDao.storeFetched`, never `update(row)`: writing back the row read before the fetch
  reverts whatever changed meanwhile, e.g. a profile switch (`selected` is per row).
  Local edits (`yamlContent != yamlBackup`) pause auto-update; on a subscription these can
  only be edits saved before configs became read-only, kept until a refresh or revert.
- **update/**: `GitHubReleases` reads the latest GitHub release for Settings' "Check for
  updates". Only the `playRelease` build type sets `BuildConfig.PLAY_STORE`, and there the
  row just opens the Play listing: Play policy allows no other update channel, so keep every
  GitHub/APK path behind that constant (R8 then strips it) and never add
  `REQUEST_INSTALL_PACKAGES`.

### Compose UI (`mobile/src/main/java/io/github/bryanheby/meowz/android/ui/`)

- **MeowzAndroidApp.kt**: navigation-compose host. Four tabs as on meow-ios (Home — VPN
  switch, route mode, exit IP, today's top traffic —, Proxy Groups, Utility, Settings);
  Subscriptions/Rules/Traffic (from Home: the top-traffic card opens Traffic in
  its grouping, App by default, a row the details narrowed to it), the YAML editor (from Subscriptions; read-only
  for a subscription, with a banner whose "Create a copy" opens the copy's editor in
  its place), Connections/DNS/Traffic/Statistics/Logs (from Utility) and Per-App Proxy (from
  Settings) are pushed routes. `SubscriptionsRoute` owns the subscription dialogs and
  launchers and answers `clash://install-config` links, which `MeowzAndroidNavHost`
  routes to it; its ViewModel lives on Home's back-stack entry, so an add or
  refresh survives leaving the page. A profile whose YAML has top-level
  `rule-providers:` gets an "Update rule sets" action (`subscribe/RuleSets.kt`,
  like Surge's "Update External Resources"): while connected it PUTs every HTTP
  rule provider of the running engine, four at a time, and reports the result in
  one snackbar. The Rules page itself only lists rules, `RULE-SET` ones included.
  Sets `testTagsAsResourceId` so `test-e2e.sh` can match on stable resource ids.
- **theme/**: brand tokens ported from meow-ios (`GlassCard.swift`). Fixed palette —
  no Material You dynamic color.
- **components/**: `GlassCard` (the universal surface), `SectionHeader`, `NavRow`,
  `DelayBadge`, `MeowzAndroidScaffold` (gradient background + transparent app bar).
- **charts/**: hand-drawn `Canvas` charts — 30-day stacked bars with tap-to-select,
  and the live dual-series speed chart.
- **screens/**: one package per screen, each a stateless composable plus a ViewModel.
- Strings live in `res/values/strings.xml` + `values-{zh-rCN,ru,fa,ar,vi,tr,my}` (and
  the same set in `:core` for the notification); `StringsParityTest` fails the build
  if a translation drifts from English, if a `values-xx` locale is missing from
  `localeFilters` (it would be stripped from the APK), or if an RTL locale (fa, ar)
  leaves a `%s` argument outside `\u2068…\u2069` isolates or opens a sentence with a
  Latin word (prefix `\u200F`).
- Text direction follows content (`MeowzAndroidTypography` sets `TextDirection.Content`);
  numeric readouts use `MeowzAndroidTextStyles.monoDigits`, which falls back to LTR, so a
  bare `1.2 MB` or IP list is not reordered under an RTL locale.

### Key Data Flow

1. The VPN switch starts the foreground service after Android grants consent. The service writes the runtime profile and starts the MeowZ engine with separate credentials for the app and dashboard controllers.
2. `VpnService` establishes the TUN and keeps the original descriptor. MeowZ duplicates the descriptor and attaches to the running engine. The service can rebuild the interface after the old attachment acknowledges shutdown.

## Module Dependencies

```
mobile → core → libmeowz_android_ffi.so → libmeowz_ffi.so
```

`:core:prepareMeowzAndroidBundle` fixes the release tag and ZIP SHA-256. When updating MeowZ, update those pins and validate the production APK against the official manifest for every packaged ABI.

## E2E Test Structure

`test-e2e.sh` verifies tun0, DNS resolution and an HTTP response from its local fixture. Uses `ssserver` on host (plain SS, no plugin) plus `python3 -m http.server` on `$SUB_PORT` serving the subscription config; on-device probes use Android's built-in `nc`/`ping` — no external binaries are pushed. Injects the Room database via sqlite3 + `run-as` (under the legacy `mihomo.db` name, doubling as the mihomo.db → meow.db migration test), triggers VPN via `am start --ez auto_connect true`, accepts VPN consent dialog via uiautomator. `TUN_WAIT_SECS` bounds the tun0 wait (default 60s).
