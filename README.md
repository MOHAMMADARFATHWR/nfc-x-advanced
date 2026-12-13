# NFC-X Advanced (`v0.2.0-beta`)

An offline-first native Android application (Kotlin, Jetpack Compose, Material 3, Room, DataStore, WorkManager, Android Keystore) for **evidence-based NFC tag diagnostics, bit-level lock analysis, safe NDEF management, and authorized recovery assessment**.

> **Status: Early Beta (`v0.2.0-beta`)** — Core detection, bit-level lock decoding, memory layout, security analysis, recovery classification, safe APDU allowlist, encrypted local storage, and local-first telemetry engines are implemented and covered by pure-JVM unit tests. Multi-device physical handset and USB OTG external reader validation is actively in progress; see the [Tested Devices & Tags Matrix](#tested-devices--tags-matrix) and [Current Limitations](#current-limitations) below.

---

## Core Design Principles

1. **Evidence-based chip identification** — Separates protocol responses (`GET_VERSION 0x60`, DESFire `90 60`, ISO 15693 `0x2B`) from probable ATQA/SAK heuristics, surfaces the evidence trail directly on the Scanner readout, and notes that cryptographic silicon authenticity requires ECC `READ_SIG (0x3C)` verification.
2. **Datasheet-exact lock decoding** — Decodes individual static and dynamic OTP lock bits, separates block-locking controls (`BL_*`) and RFU/factory bytes (e.g., NTAG213 Page 40 Byte 2 `0xBD`), and never equates `Ndef.isWritable == false` with proven permanent OTP hardware locking.
3. **Never fabricate unreadable memory** — Protected pages, unauthenticated MIFARE Classic sectors, and write-only `PWD`/`PACK` registers are marked inaccessible rather than guessed or zero-filled.
4. **Read-only by default & safer writes** — Launches in Read-Only Safe Mode, enforces a default-deny APDU allowlist, checks NTAG21x per-page `WRITE (0xA2)` ACK/NACK frames with post-write read-back verification (`COMPLETE_SUCCESS` vs `PARTIAL_CONFIGURATION`), and requires a structured final review modal before irreversible lock operations.
5. **Strictly offline & authorized-only** — Declares **no `INTERNET` permission**, sets `android:allowBackup="false"`, never stores passwords/keys, and excludes brute-forcing, key extraction, cryptographic bypasses, replay attacks, and access-card cloning.

---

## Feature Maturity Breakdown

| Module | Implementation Scope | Current Maturity |
| :--- | :--- | :---: |
| **Android NFC Scanner & NDEF Decoder** | `NfcAdapter.enableReaderMode` (`NFC_A/B/F/V`), intent fallback, latency timing, NDEF TNF/RTD/WSC/vCard/AAR parsing | **Implemented** *(JVM-tested; physical handset matrix pending)* |
| **Intelligent Detection Engine** | `IsoManufacturerRegistry`, NTAG/MIFARE/ISO 14443-B/Fallback rules, numeric confidence scorer with discrepancy caps | **Implemented & Unit-Tested** |
| **Bit-Level Lock Decoder & Security Analyzer** | `ChipProfileRegistry` + `LockBitDecoder` (NTAG213/215/216, Ultralight C/EV1), separated NDEF / OTP / Config lock states | **Implemented & Unit-Tested** |
| **Memory Studio & Scan Diff** | Page/block Hex+ASCII map, exact bit-locked region tagging, scan comparison diff, sanitized JSON/CSV/PDF export | **Implemented & Unit-Tested** |
| **Read-Only Recovery Intelligence** | 5-tier classification, Recovery Capability Matrix, credential modifiability estimate, migration chip recommendations | **Implemented & Unit-Tested** |
| **Authorized Tag Writer** | NDEF write/format, NTAG21x password setup, permanent lock review dialog, ACK/NACK & read-back verification | **Implemented** *(partial-write logic unit-tested; field testing pending)* |
| **Safe APDU Inspector** | Default-deny ISO 7816-4 / DESFire read-only allowlist, Case 1–4S structural parser, `SW1/SW2` decoder | **Implemented & Unit-Tested** |
| **Local Vault & Opt-In Offline Analytics** | Room + Android Keystore AES-256-GCM history, WorkManager retention, opt-in zero-PII Room telemetry, local crash capture | **Implemented & Unit-Tested** |
| **External USB OTG Readers (CCID / PN532)** | `UsbCcidTransport` (CCID Rev 1.1) & `Pn532HsuTransport` (115200 HSU) framing + 4-stage HAL lifecycle | **Experimental / Partial** *(requires multi-OEM USB OTG validation)* |
| **Proxmark3 CDC-NG & Vendor BLE GATT** | USB VID/PID detection & bonded Bluetooth enumeration only | **Planned Roadmap** *(not yet operational for tag transceive)* |

---

## How NFC-X Advanced Compares to Existing Tools

| Tool | Primary Strength | Where NFC-X Advanced Differs |
| :--- | :--- | :--- |
| **NFC Tools** | Mature, general-purpose NDEF writer and task automation across Android/iOS | NFC-X focuses on diagnostic forensics: datasheet bit-level lock decoding, separated NDEF vs OTP lock reporting, explicit confidence evidence trails, and partial-write reporting. |
| **NXP TagInfo** | Authoritative NXP silicon database and field-proven real-device coverage | TagInfo is closed-source and read-only; NFC-X is an inspectable Kotlin/Compose codebase combining read-only forensics with guarded authorized writes, scan diffing, and zero-network local telemetry. |
| **libnfc / pcsc-tools (Desktop)** | Battle-tested desktop USB CCID and PN532 drivers | NFC-X targets mobile-first workflows on Android with an offline encrypted history vault and structured recovery assessment reports. Desktop `libnfc` remains far more mature for external USB hardware today. |
| **Proxmark3 Client** | Full HF + 125 kHz LF RF signal research and custom firmware tooling | Android built-in NFC is 13.56 MHz only and cannot replace a Proxmark3. NFC-X is strictly a lawful Android diagnostic and management tool—not a cracking or emulation suite. |

---

## Tested Devices & Tags Matrix

To keep claims verifiable, simulation/unit coverage is listed separately from physical hardware testing. Contributions with real handset/tag logs are welcome via [CONTRIBUTING.md](CONTRIBUTING.md).

### Automated Pure-JVM Verification (Passing in CI / Local Gradle)
- **Detection & Confidence Scoring**: `IntelligentNfcDetectionEngineTest` (NTAG213/215/216, MIFARE Classic/Ultralight/DESFire, ISO 14443-B, ISO 15693, discrepancy caps)
- **Datasheet Lock-Bit Decoding & Recovery Matrix**: `LockBitAndRecoveryIntelligenceTest` (NTAG213/215/216 granular lock ranges, `BL_*` separation, RFU `0xBD` exclusion, separated NDEF read-only vs OTP lock)
- **Protocol Allowlist & Experimental Transport Framing**: `HardenedProtocolAndTransportTest` (default-deny APDU allowlist, NTAG ACK/NACK parsing, CCID bulk header & PN532 HSU checksum framing)
- **Crypto, Sanitization & Local-First Telemetry**: `SecurityAndReportExporterTest`, `OfflineTelemetryAndCrashTest`, `NfcEngineUnitTest`

### Physical Handset & Tag Field Matrix *(Community / Maintainer Validation Tracker)*

| Device / NFC Controller | Android API | NTAG213/215/216 | MIFARE Classic 1K | MIFARE DESFire | ISO 15693 | USB OTG (ACR122U / PN532) | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Google Pixel (NXP PN557/SN110) | API 34–36 | Pending | Pending | Pending | Pending | Pending | Awaiting field run |
| Samsung Galaxy (STMicro / NXP) | API 33–35 | Pending | Pending | Pending | Pending | Pending | Awaiting field run |
| Broadcom NFC Handset | API 31–34 | Pending | Expected `NfcA` only | Pending | Pending | Pending | Awaiting field run |

---

## Local-First Offline Analytics & Crash Reporting

Because NFC-X Advanced declares **no `INTERNET` permission**, no analytics SDK (such as Firebase Analytics or Crashlytics) is included:

- **Opt-In Local Telemetry (`Settings → Local-First Diagnostics`)**: Disabled by default. When enabled, records non-identifying operational counts locally in Room (`diagnostic_events`): tag family distribution, confidence tier distribution, average RF latency, write outcomes (`COMPLETE_SUCCESS` / `PARTIAL_CONFIGURATION` / `ABORTED_BEFORE_WRITE` / `FAILED`), and external reader probe outcomes. **Never records tag UIDs, NDEF contents, passwords, or keys.**
- **Local Sanitized Crash Capture (`OfflineCrashRecorder`)**: Captures uncaught exceptions into app-private `filesDir/crash_reports/` with automatic redaction of hex UIDs and secret key/password patterns. Users can inspect crash counts, export a sanitized JSON telemetry/crash bundle manually via Android Share (`FileProvider`), or wipe all logs in one tap.

---

## Current Limitations

- **Physical multi-OEM coverage**: While Android NFC API calls and bit-level parsers follow NXP/ISO datasheets and pass JVM unit tests, real-world RF timing and controller quirks across NXP, STMicroelectronics, and Broadcom handsets still require physical multi-device validation.
- **External USB OTG readers are experimental**: Android USB OTG power delivery and OEM `UsbManager` behavior vary widely; ACR122U readers frequently require an externally powered USB hub. Proxmark3 CDC-NG packet framing and vendor-specific Bluetooth GATT APDU tunnels are **not yet implemented**.
- **125 kHz LF RFID is unsupported on built-in NFC**: Android NFC radios operate only at 13.56 MHz (HF).
- **No forgotten password / OTP lock bypass**: Hardware OTP lock fuses are physically irreversible, and write-only NTAG `PWD`/MIFARE/DESFire keys have no manufacturer backdoor.
- **Packaging note**: Release builds enable R8 code minification and resource shrinking (`app/proguard-rules.pro`), use theme `Theme.NfcXAdvanced`, and version `0.2.0-beta`. For environments forked outside this workspace, update `applicationId` and `namespace` to your own domain before publishing to Google Play.

---

## Architecture Overview

Clean Architecture + MVVM with unidirectional `StateFlow`, Room (KSP), DataStore, WorkManager, and constructor injection (`NfcXAppContainer`):

- `domain/detection/` — `IntelligentNfcDetectionEngine`, `ChipProfileRegistry`, `ProtocolDetectionRules`, `IsoManufacturerRegistry`, `ConfidenceScorer`
- `domain/security/` — `LockBitDecoder` (datasheet bit-level Type 2 static/dynamic lock parser)
- `domain/engine/` — `DiagnosticsEngine`, `MemoryAnalysisEngine`, `SecurityAnalyzerEngine`, `AuthorizedRecoveryEngine`, `NdefParserEngine`
- `nfc/` — `AndroidNfcTagReader`, `AndroidNfcTagWriter`, `ApduEngine` (default-deny allowlist), `SimulatedTagProfiles`
- `hardware/` — `ExternalReaderHal` (4-stage lifecycle), `UsbCcidTransport`, `Pn532HsuTransport` *(experimental)*
- `data/` — `NfcXDatabase` (Room v2: `scan_history` + `diagnostic_events`), `ScanHistoryRepository`, `LocalTelemetryRepository`, `SettingsDataStore`, `HistoryRetentionWorker`
- `security/` — `KeystoreCryptoManager` (AES-256-GCM), `ReportExporter` (sanitized JSON/CSV/PDF), `OfflineCrashRecorder`
- `ui/` — 10 adaptive Jetpack Compose Material 3 screens (`NavigationBar` + Drawer on compact widths, `NavigationRail` on expanded widths)

---

## Build & Testing

### Requirements
- Android Studio Ladybug / Meerkat or newer
- JDK 11+ & Android SDK 36 (`minSdk 24`, `targetSdk 36`)

### Build Debug & Release APKs
```bash
./gradlew :app:assembleDebug
```

### Run Pure-JVM Unit Test Suites
```bash
./gradlew :app:testDebugUnitTest \
  --tests "com.example.nfcx.LockBitAndRecoveryIntelligenceTest" \
  --tests "com.example.nfcx.HardenedProtocolAndTransportTest" \
  --tests "com.example.nfcx.IntelligentNfcDetectionEngineTest" \
  --tests "com.example.nfcx.NfcEngineUnitTest" \
  --tests "com.example.nfcx.SecurityAndReportExporterTest" \
  --tests "com.example.nfcx.OfflineTelemetryAndCrashTest"
```

---

## Roadmap

| Milestone | Scope | Status |
| :---: | :--- | :---: |
| `0.1.0` | Core Android NFC reader/writer, 10 Compose screens, Keystore AES-256-GCM vault, default-deny APDU allowlist, experimental CCID/PN532 transports | Completed |
| `0.2.0-beta` | Datasheet bit-level `LockBitDecoder`, separated NDEF vs OTP lock states, final permanent-lock review dialog, Read-Only Recovery Capability Matrix, R8 release rules, opt-in local Room telemetry & offline crash capture | Current |
| `0.3.0` | Multi-handset physical validation matrix (NXP / STMicro / Broadcom) + signed debug/beta GitHub APK releases + real-device screenshots | Planned |
| `0.4.0` | Optional NXP ECC originality signature (`READ_SIG 0x3C`) verification & hardened USB OTG physical reader validation | Planned |
| `0.5.0` | Proxmark3 CDC-NG read-only telemetry framing & vendor Bluetooth GATT profiles (e.g., ACR1255U-J1) | Planned |

---

## Recommended GitHub Repository "About" Description

> Offline native Android (Kotlin + Jetpack Compose) NFC diagnostics, bit-level lock analysis, safe NDEF writer, and authorized recovery workbench. Zero network permissions.

---

## Ethical Use Policy

NFC-X Advanced is built strictly for lawful RF diagnostics, protocol education, hardware compatibility testing, and management of NFC tags you own or are explicitly authorized to administer. Password brute-forcing, unauthorized key extraction, cryptographic bypasses, replay attacks, and access-card cloning are strictly out of scope and prohibited.
