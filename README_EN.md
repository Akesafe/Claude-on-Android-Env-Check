<p align="center">
  <img src="docs/logo.png" width="96" alt="Claude Env Check" />
</p>

<h1 align="center">Claude Env Check</h1>

<p align="center">
  <a href="README.md">中文</a> | English
</p>

<p align="center">
  A lightweight native Android utility to inspect network and system risk signals exposed to the Claude app, using the same permissions and local APIs as the official client.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Android-8.0%2B-3DDC84?logo=android&logoColor=white" />
  <img src="https://img.shields.io/badge/APK-~225%20KB-0F172A" />
  <img src="https://img.shields.io/badge/License-MIT-blue" />
</p>

<p align="center">
  <img src="docs/screenshots/main-leak-en.png" width="240" alt="CN IP Leak" />
</p>

## What It Checks

See the [Claude Android Static Analysis Report (Chinese)](docs/claude-apk-audit.md) for the APK audit behind these checks.

| Item | Method |
| :--- | :--- |
| Exit IP | Parallel HTTP/TCP, IPv6, UDP (STUN), and recursive DNS egress checks |
| VPN / Proxy | `TRANSPORT_VPN`, `NET_CAPABILITY_NOT_VPN`, `tun`/`wg` interfaces, and system HTTP proxy |
| Timezone & Locale | System `TimeZone` and `Locale`, cross-checked against exit IP timezone |
| Airplane Mode | `AIRPLANE_MODE_ON` and live broadcast monitoring |
| Carrier / SIM | Permission-free `TelephonyManager` fields (SIM/network ISO, CarrierId) |
| System Integrity | `verifiedbootstate`, `flash.locked`, Root/Hook traces, and GMS status. <u>Local heuristic only; verify with Play Integrity API Checker</u> |

The details page also shows `com.anthropic.claude` installer source and official certificate verification, app SSAID, and one-tap report copying.

## Network & Privacy

The app only contacts the following public endpoints for exit IP detection. There is no custom backend and no telemetry or device data upload:

- HTTP egress & geolocation: `ipwho.is`, `ipinfo.io`
- IPv6 egress: `api6.ipify.org`, `v6.ident.me`
- UDP (STUN): `stun.cloudflare.com`, `stun.l.google.com`, `stun.nextcloud.com`, `stun.sipgate.net`, `stun.voip.blackberry.com` (fallback: `stun.miwifi.com`, `stun.qq.com`)
- Recursive DNS egress: `whoami.akamai.net`

## Install & Build

Download the APK from [Releases](https://github.com/Akesafe/Claude-on-Android-Env-Check/releases) (Android 8.0+).

Build from source or run unit tests:

```bash
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

## Notes

- Not affiliated with Anthropic; for local diagnostics only.
- Licensed under the [MIT License](LICENSE).
