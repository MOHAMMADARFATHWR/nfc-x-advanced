<div align="center">

# NFC-X Advanced

**Production-Grade NFC & RFID Diagnostics, Memory Forensics, Security Analysis, External Hardware Lab & Authorized Recovery Platform for Android**

[![Platform](https://img.shields.io/badge/Platform-Android%20(API%2024%E2%80%9336)-00E5FF?style=for-the-badge&logo=android&logoColor=0A0D12)](https://developer.android.com)
[![Language](https://img.shields.io/badge/Kotlin-Jetpack%20Compose%20%2B%20M3-3B82F6?style=for-the-badge&logo=kotlin&logoColor=white)](https://kotlinlang.org)
[![Privacy](https://img.shields.io/badge/Privacy-100%25%20Offline%20%7C%20Keystore%20AES--256--GCM-10B981?style=for-the-badge)](#security--privacy-architecture)
[![Ethics](https://img.shields.io/badge/Compliance-Authorized%20Diagnostics%20Only-F59E0B?style=for-the-badge)](#ethical-boundaries)

</div>

---

## Overview

**NFC-X Advanced** is a modular, offline-first Android engineering workbench built for RF protocol researchers, embedded engineers, security auditors, and authorized NFC tag administrators. Rather than offering surface-level NDEF reading alone, it combines a rule-based chip fingerprinting pipeline, transparent memory inspection, documented security register analysis, authorized recovery guidance, an external USB/Bluetooth reader abstraction layer, and an interactive ISO/IEC 7816-4 APDU research lab.

Designed with a high-contrast **Dark Graphite + Electric Cyan** cybersecurity interface (`Space Grotesk`, `Inter`, and `JetBrains Mono`), adaptive layouts (`NavigationBar` + `ModalNavigationDrawer` on phones, persistent `NavigationRail` on tablets/foldables), and read-only safety locks enabled by default.

---

## Core Modules

| Module | Capabilities |
| :--- | :--- |
| **1. Dashboard** | Live NFC radio status, last scanned tag telemetry, external reader bridge status, diagnostic rule pass rate, supported protocol matrix, and quick launch to all 10 modules. |
| **2. Live Scanner** | Real-time 13.56 MHz RF discovery (`NfcAdapter.enableReaderMode` + intent dispatch), Read-Only Safe Mode toggle, latency measurement, automatic tech badges, NDEF decoder, raw hex viewer, and labeled **Developer Simulation Lab** profiles. |
| **3. Intelligent Detection Engine** | Modular rule pipeline (`NtagSeriesRule`, `MifareFamilyRule`, `Iso14443BRule`, `MultiProtocolFallbackRule`) with ISO/IEC 7816-6 manufacturer lookup, Random UID (`0x08`) handling, ATQA/SAK/ATS & NFC-B Protocol Info decoding, and weighted `ConfidenceScorer` with clone/mismatch anomaly downgrading. |
| **4. Tag Explorer & Management Studio** | Transparent classification evidence, decoded protocol registers, and authorized NDEF writing (Text, URI, vCard Contact, Wi-Fi WSC, Android AAR), tag formatting, documented NTAG21x password configuration, and permanent read-only locking with pre-validation, confirmation dialogs, and post-operation read-back verification. |
| **5. Memory Analysis Studio** | Interactive color-coded visual memory map, page/block Hex & ASCII dump, per-page read/write permission states, **Authorized Scan Comparison** byte-level diffing, and sanitized **JSON / CSV / PDF** report exports. Never fabricates unreadable or write-only pages. |
| **6. Security Configuration Analyzer** | Documented NTAG213/215/216 inspection (`AUTH0`, `ACCESS`, `PROT`, `CFGLCK`, `AUTHLIM`, static/dynamic lock bits), MIFARE Classic hardware & sector authentication diagnostics, MIFARE DESFire ISO-DEP capability inspection, and explicit reporting of unavailable/write-only metadata. |
| **7. Authorized Recovery Assistant** | Classifies tags into **Recoverable Configuration**, **Credential-Dependent Access**, **Irreversible Hardware Configuration**, **Unsupported Recovery**, or **Unknown Security Status**, providing manufacturer-documented workflows for forgotten passwords, permanent lock usability assessment, and issuer-managed access cards. |
| **8. External Hardware Lab** | Pluggable Hardware Abstraction Layer (`ExternalNfcReaderDriver`) using Android USB Host OTG (`UsbManager`) and Bluetooth (`BluetoothManager`) APIs to detect and report compatibility for **ACS ACR122U**, **ACR1252U**, **NXP PN532 (HSU UART)**, **Proxmark3 (CDC-ACM)**, **USB CCID**, and **Bluetooth/BLE NFC** readers. |
| **9. Protocol Research Laboratory** | Filterable protocol curriculum (13.56 MHz modulation, anti-collision, ISO 14443-A/B, ISO 15693, NDEF, ISO 7816-4 APDU, contactless cryptography) plus a **Safe APDU Inspector** with curated read-only presets, CLA/INS/P1/P2 + SW1/SW2 decoding, and destructive command blocking. |
| **10. Encrypted History & Settings** | Local Room database encrypted with Android Keystore AES-256-GCM, search, compare, validated JSON import, WorkManager retention cleanup (`7 / 30 / 90` days), UID export masking, and zero-network privacy controls. |

---

## Supported NFC Technologies & Chip Families

- **RF Protocols**: `NFC-A` (ISO 14443-3A), `NFC-B` (ISO 14443-3B/4B), `NFC-F` (JIS X 6319-4 / FeliCa), `NFC-V` (ISO 15693), `ISO-DEP` (ISO 14443-4), `NDEF`, `NDEF Formatable`
- **NFC Forum Tag Types**: Type 1 (Topaz), Type 2, Type 3, Type 4, Type 5
- **Chip Families**:
  - **NXP NTAG Series**: `NTAG213`, `NTAG215`, `NTAG216`, `NTAG I2C Plus` (confirmed via `GET_VERSION 0x60` + Capability Container cross-check)
  - **MIFARE Ultralight**: Original, `Ultralight C` (3DES), `Ultralight EV1` (48B & 128B)
  - **MIFARE Classic**: Mini (320B), 1K, 4K (where device hardware supports `MifareClassic`; strictly probable without assuming genuine silicon from ATQA/SAK alone)
  - **MIFARE Plus & DESFire**: `MIFARE Plus`, `DESFire EV1`, `DESFire EV2 / EV3`
  - **Vicinity & Smart Cards**: `ISO 15693 / ICODE SLIX`, `Sony FeliCa`, `ISO 14443-4B Smart Cards`

---

## Architecture

Clean Architecture with MVVM, unidirectional `StateFlow`, Repository pattern, and constructor-based dependency injection (`NfcXAppContainer`):

```text
app/src/main/java/com/example/
├── MainActivity.kt                        # Edge-to-edge host, NfcAdapter ReaderMode, USB OTG & FileProvider
├── ui/theme/                              # Dark graphite M3 ColorScheme, Shapes & bundled Google Fonts
└── nfcx/
    ├── NfcXApplication.kt                 # Application entrypoint & NfcXAppContainer DI graph
    ├── domain/
    │   ├── model/NfcModels.kt             # @Serializable immutable domain models & telemetry contracts
    │   ├── detection/                     # Modular Intelligent NFC Detection Engine & ConfidenceScorer
    │   └── engine/                        # NDEF parser, Memory & Diff engine, Security, Recovery, Diagnostics
    ├── nfc/                               # Real Android NFC reader/writer, safe APDU engine & Dev Sim profiles
    ├── hardware/                          # Pluggable USB Host OTG & Bluetooth ExternalReaderHal
    ├── security/                          # Android Keystore AES-256-GCM crypto & sanitized JSON/CSV/PDF exporter
    ├── data/
    │   ├── local/                         # Room database, DAO & encrypted ScanHistoryEntity
    │   ├── preferences/                   # Jetpack DataStore safety & privacy preferences
    │   ├── worker/                        # WorkManager offline history retention worker
    │   ├── protocol/                      # Protocol Research Lab knowledge base
    │   └── repository/                    # ScanHistoryRepository
    └── ui/
        ├── components/                    # Technical grid Canvas, CyberPanel, pills & safety dialogs
        ├── navigation/                    # Type-safe @Serializable Navigation Compose routes
        ├── viewmodel/                     # NfcXViewModel
        ├── screens/                       # 10 dedicated Material 3 Compose screens
        └── NfcXAppShell.kt                # Adaptive phone/tablet shell
```

---

## Security & Privacy Architecture

- **100% Local & Offline**: No scan telemetry or tag data is transmitted to any external server; `android:allowBackup="false"` prevents automatic cloud backups of local databases.
- **Hardware-Backed Encryption**: Scan history reports are encrypted at rest with **AES-256-GCM** using `AndroidKeyStore` and a fresh 96-bit IV per record.
- **Zero Credential Persistence**: Passwords, `PWD`/`PACK` bytes, Wi-Fi passphrases, and authentication keys are never logged or stored in scan history or exported reports.
- **Hardened Imports & Exports**:
  - CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`).
  - JSON/CSV/PDF exports support optional UID masking (`04:XX:XX:XX:19`) and write strictly inside scoped cache directories shared via non-exported `FileProvider`.
  - Imported JSON reports enforce a `512 KB` ceiling and strict schema validation.
- **Least-Privilege Permissions**: Requests `NFC` and `VIBRATE` at install time; requests Android 12+ `BLUETOOTH_CONNECT`/`BLUETOOTH_SCAN` (`neverForLocation`) only at runtime when scanning paired external Bluetooth readers; marks hardware features optional so non-NFC devices can still run Protocol Lab, History, and USB/BT tools.

---

## Ethical Boundaries

> **Authorized Diagnostics Only**: NFC-X Advanced is designed strictly for legitimate RF engineering, hardware diagnostics, protocol research, and owner-authorized tag management. It intentionally excludes password brute-forcing, unauthorized key extraction, cryptographic bypasses, replay attacks, and access-card cloning.

---

## Building & Testing

### Prerequisites
- Android Studio (Ladybug / Meerkat or newer)
- JDK 11+
- Android SDK 36 (`minSdk 24`, `targetSdk 36`)

### Build Debug APK
```bash
./gradlew :app:assembleDebug
```

### Run Unit Tests
```bash
# Run core NFC detection, NDEF, APDU, memory diff, security, recovery & crypto tests
./gradlew :app:testDebugUnitTest \
  --tests "com.example.nfcx.IntelligentNfcDetectionEngineTest" \
  --tests "com.example.nfcx.NfcEngineUnitTest" \
  --tests "com.example.nfcx.SecurityAndReportExporterTest"

# Run full unit + Robolectric Compose UI test suite (requires Robolectric SDK cache/network)
./gradlew :app:testDebugUnitTest
```

### Testing Without Physical NFC Hardware
Open the **Scanner** tab and select any profile under **Developer Simulation Tag Environment** (clearly badged `DEV SIMULATION`):
- `NTAG215 — Password-Protected`
- `NTAG213 — Permanently Locked`
- `NTAG213 — Open Programmable`
- `MIFARE Classic 1K — Access Card`
- `MIFARE DESFire EV2 — ISO-DEP`
- `ISO 15693 — ICODE SLIX (Type 5)`
- `ISO 14443-4B — Smart Card (NFC-B)`
- `MIFARE Ultralight C — 3DES Type 2`
