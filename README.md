# Meow

![Feature Graphic](fastlane/metadata/android/en-US/images/featureGraphic.png)

A Clash/meow Android client with a native Jetpack Compose UI, powered by [meow-rs](https://github.com/meow-rs/meow-rs) and lwip-based tun2socks.

An iOS port is in public beta — see [madeye/meow-ios](https://github.com/madeye/meow-ios).

## Download

[<img src="https://play.google.com/intl/en_us/badges/static/images/badges/en_badge_web_generic.png" alt="Get it on Google Play" height="80">](https://play.google.com/store/apps/details?id=io.github.madeye.meow)
[<img src="https://img.shields.io/badge/Download_from-GitHub-333?style=for-the-badge&logo=github&logoColor=white" alt="Download from GitHub" height="80">](https://github.com/madeye/meow/releases/latest)
[<img src="https://img.shields.io/badge/iOS-TestFlight_Beta-0070F5?style=for-the-badge&logo=apple&logoColor=white" alt="Join the iOS TestFlight public beta" height="80">](https://testflight.apple.com/join/nnDAn7ZH)

Untested builds of the latest `main` (arm64-v8a) are attached as the `meow-arm64-v8a-apk` artifact of each [APK workflow run](https://github.com/meow-rs/meow-android/actions/workflows/apk.yml). Each one is signed with a throwaway key, so uninstall any other Meow build before installing it.

## Architecture

```
Compose UI (Kotlin)
    |  ViewModels over StateFlow; OkHttp to the engine's loopback API
    v
Android Native (Kotlin)
    |  VpnService + AIDL IPC
    |  JNI (System.loadLibrary)
    v
Rust FFI (libmeow_android_ffi.so)
    |  lwip netstack tun2socks
    |  Per-socket VpnService.protect() via JNI
    v
meow-rs (Cargo dependency)
    |  Tunnel, Config, Proxy, API
    v
Network
```

### MeowZ release bundle

During the native-library migration, the app continues to compile the kernel from its pinned submodule. The Android Full workflow also checks that its JNI toolchain can link against the published C ABI.

Run `./gradlew :core:prepareMeowzAndroidBundle` to download the pinned [MeowZ v1.2.0 Full bundle](https://github.com/BryanHeBY/MeowZ/releases/tag/v1.2.0) with curl and verify it. The task extracts its headers, manifest, licenses, and four Android libraries into `core/build/meowz/android-bundle/`. For an offline run, pass `-PMEOWZ_ANDROID_ZIP=/path/to/meowz-android-ffi-v1.2.0-full.zip`. Both paths enforce the same SHA-256 pin. Android Full CI verifies this bundle before the app build.

## Features

- **Proxy Protocols**: Shadowsocks, Trojan, AnyTLS, Direct
  - Shadowsocks plugins: built-in `simple-obfs` (HTTP/TLS) and `v2ray-plugin`
    (WebSocket, optional TLS) — no external SIP003 binary required
- **Transports**: TLS (with ECH), WebSocket, gRPC, HTTP/2, HTTPUpgrade
- **Rule Engine**: Domain, IP, port, geo-based routing, rule-providers, proxy groups
- **tun2socks**: Userspace lwIP netstack (patched `lwip` crate)
- **DNS**: Engine-owned fake-IP resolver; every in-TUN DNS query is answered
  in-process and upstream lookups bypass the tunnel via protected sockets.
  Built-in DNS is enabled by default, using `119.29.29.29` and `223.5.5.5`
  over TCP. To use the profile's DNS settings (including supported DoT/DoH
  upstreams), turn off Settings > Network > Built-in DNS; a running VPN
  switches over without reconnecting, keeping its fake IPs.
  An explicitly saved choice is preserved, and every query type (A/AAAA,
  HTTPS, TXT, MX, PTR, …) uses the chosen upstreams. Profile mode falls
  back to the built-in pool on configuration-load failure, not on later
  query timeouts.
- **Socket Protection**: Per-socket `VpnService.protect(fd)` via JNI callback
- **REST API**: Embedded external controller (`127.0.0.1:9090`) drives the
  live connections, logs, rules, DNS cache, and traffic views. It requires a
  secret, random per VPN start unless the profile sets `secret:`, so other
  apps on the device cannot read it; set `secret:` to use an on-device
  dashboard
- **Compose UI**: Shadowrocket-style tab view, styled to match the iOS app
  - Home: VPN toggle, connection status, route mode (Rule / Global / Direct,
    remembered across reconnects) and the live Rules view; the top-right
    button opens Subscriptions: switch profiles, add/edit/remove, share/scan
    them as QR codes, YAML editor, import/export config, and update a
    profile's rule sets (`rule-providers:`) on demand while connected.
    Subscription configs are read-only, as on Surge (every update replaces
    them): create a copy to edit one
  - Proxy Groups: proxy group & node selection, per-group latency tests
  - Utility: live Connections and DNS-cache views powered by the REST API,
    Traffic (data usage today and this month, then traffic by host, app,
    proxy and network for today, this month or last month, kept on the
    device), Statistics (as on Surge: session start and uptime, traffic by
    Wi-Fi / Ethernet and cellular, and by proxy) and Logs, grouped as on the
    iOS app
  - Settings: Version, network config, per-app VPN proxy/bypass, start on
    boot (connects the VPN with the selected profile once the phone has
    booted), connectivity diagnostics, about
- **i18n**: English, Chinese (zh_CN), Russian, Persian, Arabic, Vietnamese,
  Turkish, Burmese (Persian and Arabic right-to-left); on Android 13+ the
  language can be set per app in system settings
- **E2E Tests**: Automated with ssserver + Android emulator (SS and HTTP-proxy harnesses)

## Building

### Prerequisites

- Android SDK (API 36) with NDK 27.0.12077973 (AGP 8.13's default `ndkVersion`)
- Rust toolchain with Android targets:
  ```
  rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
  ```
- JDK 17–25

### Build

```bash
# Build debug APK (arm64 only, release Rust)
export JAVA_HOME=/path/to/jdk
./gradlew :mobile:assembleDebug -PTARGET_ABI=arm64 -PCARGO_PROFILE=release
```

The APK is at `mobile/build/outputs/apk/debug/mobile-debug.apk`.

### E2E Test

```bash
# Requires: ssserver, Android emulator, adb
./test-e2e.sh
```

## Project Structure

```
core/                           Android library module
  src/main/java/                Kotlin: VPN service, AIDL, Room DB
  src/main/rust/
    meow-android-ffi/         Rust FFI crate (JNI + tun2socks)
  src/main/java/.../api/        Engine controller client (REST + websocket)
  src/main/java/.../repo/       Profiles, per-app proxy, traffic history
mobile/                         Android app module (Compose UI host)
  src/main/java/.../ui/theme/   Brand tokens shared with the iOS app
  src/main/java/.../ui/screens/ Home, Subscribe, Utility, Settings,
                                Traffic, Statistics, Connections, Logs, DNS, Rules,
                                Per-app proxy, YAML editor
  src/main/res/values{,-zh-rCN,-ru,-fa,-ar,-vi,-tr,-my}
                                Localization (en, zh_CN, ru, fa)
test-e2e.sh                     End-to-end test script (Shadowsocks)
test-e2e-http.sh                End-to-end test script (HTTP proxy)
```

## License

[MIT](LICENSE) - Max Lv <max.c.lv@gmail.com>

### Pinned MeowZ kernel

Initialize the fork submodule after cloning (or after updating the app):

```sh
git submodule update --init --recursive
```

The Android FFI builds the Rust dependencies from `vendor/meow-rs`; the
Git link pins the exact kernel revision. Treat the submodule and Cargo
lockfile as one update. For the Android build, continue to use the app's
documented Gradle/NDK setup.

### MeowZ editions

ZeroTier is on by default. Use `-PZEROTIER=false` for MeowZ Lite; that
variant does not build or link ZeroTier, compile the overlay storage and UI,
or expose the overlay controls. Both use the same Meow engine and their own
app data. Lite uses application ID `io.github.bryanheby.meowz.lite` and can be
installed next to MeowZ; Android still allows only one active VPN. Both editions
handle the existing subscription import links (Android shows a chooser if needed).

```bash
./gradlew :mobile:assembleDebug -PTARGET_ABI=arm64 -PZEROTIER=false
./tools/build-editions.sh debug   # both APKs under build/editions/debug/
./tools/build-editions.sh release # both ARM64 release APKs
```

A debug build is debug-signed. Release builds are unsigned unless the existing
release keystore is configured. The GitHub Actions **Android editions** workflow
checks each edition independently and uploads its debug APK.
