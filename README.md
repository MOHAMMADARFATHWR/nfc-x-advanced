<div align="center">

<img src="app/src/main/res/drawable/img_nfcx_icon_1797161600857.jpg" alt="NFC-X Advanced Emblem" width="128" style="border-radius: 24px;" />

# ⚡ NFC-X Advanced

### *Next-Generation Android NFC & RFID Diagnostics, Memory Forensics, Security Analysis & Authorized Recovery Workbench*

[![Android](https://img.shields.io/badge/Android-API%2024%E2%80%9336-00E5FF?style=for-the-badge&logo=android&logoColor=0A0D12)](#build--installation)
[![Kotlin](https://img.shields.io/badge/Kotlin-2.4%20%7C%20Coroutines%20%2B%20Flow-3B82F6?style=for-the-badge&logo=kotlin&logoColor=white)](#technology-stack)
[![Jetpack Compose](https://img.shields.io/badge/UI-Jetpack%20Compose%20%2B%20Material%203-0EA5E9?style=for-the-badge&logo=jetpackcompose&logoColor=white)](#screens--user-experience)
[![Encryption](https://img.shields.io/badge/Vault-Android%20Keystore%20AES--256--GCM-10B981?style=for-the-badge&logo=shield&logoColor=white)](#security--privacy-architecture)
[![Offline](https://img.shields.io/badge/Network-100%25%20Local%20Offline-1E293B?style=for-the-badge)](#security--privacy-architecture)
[![Ethics](https://img.shields.io/badge/Policy-Authorized%20Diagnostics%20Only-F59E0B?style=for-the-badge)](#ethical-boundaries--authorized-use)

<br />

<img src="app/src/main/res/drawable/img_dashboard_hero_1797161604190.jpg" alt="NFC-X Advanced Hardware Telemetry Visual" width="88%" style="border-radius: 16px;" />

<br /><br />

[Architecture](#-system-architecture) •
[Core Capabilities](#-core-capabilities) •
[Detection Engine](#-intelligent-nfc-detection-engine) •
[Hardware Lab](#-external-hardware-compatibility-matrix) •
[Security & Schema](#-security--privacy-architecture) •
[Build & Test](#-build--installation)

</div>

---

## 🎯 Why NFC-X Advanced?

Most Android NFC apps stop at reading a URL or writing a plain text record. **NFC-X Advanced** is engineered as a **principal-grade RF diagnostic and research platform** built on documented Android NFC, USB Host OTG, Bluetooth, and Keystore APIs:

- 🔍 **Never overclaims silicon authenticity** — explicitly separates **Hardware-Confirmed Protocol Responses** (`GET_VERSION 0x60`, DESFire `90 60`, ISO 15693 `0x2B`) from **Probable** ATQA/SAK family matches, notes that cryptographic silicon authenticity requires ECC `READ_SIG (0x3C)` verification, and treats UID/CC mismatches as discrepancy evidence rather than proof of cloning.
- 🧠 **Never fabricates unreadable memory** — protected pages, unauthenticated MIFARE Classic sectors, and write-only `PWD`/`PACK` registers are strictly marked inaccessible.
- 🛡️ **Read-Only by default & default-deny APDU allowlist** — prevents accidental overwrites or permanent OTP lock-bit damage, validates every NTAG21x `WRITE (0xA2)` ACK/NACK response with partial-configuration reporting, and restricts the APDU inspector to an explicit allowlist of read-only ISO 7816-4 / DESFire command structures.
- ⚖️ **Strictly ethical & authorized** — delivers manufacturer-documented recovery guidance without password brute-forcing, key extraction, replay attacks, cryptographic bypasses, or access-card cloning.

---

## 🗺️ System Architecture

Built with **Clean Architecture + MVVM**, unidirectional `StateFlow`, Repository pattern, and lightweight constructor injection (`NfcXAppContainer`):

```mermaid
flowchart TB
    subgraph UI["Jetpack Compose Material 3 UI (10 Adaptive Screens)"]
        NAV["NfcXAppShell\nNavigationBar + Drawer (Phone) | NavigationRail (Tablet)"]
        VM["NfcXViewModel\nUnidirectional StateFlow"]
        NAV <--> VM
    end

    subgraph DOMAIN["Domain & Rule-Based Intelligence Layer"]
        DET["IntelligentNfcDetectionEngine\nISO 14443-A/B • MIFARE • NTAG • ConfidenceScorer"]
        NDEF["NdefParserEngine\nTNF 0x00–0x06 • RTD • Wi-Fi WSC • vCard • AAR"]
        MEM["MemoryAnalysisEngine\nPage/Block Map • Lock Bit Decoder • Scan Diff"]
        SEC["SecurityAnalyzerEngine\nNTAG CFG0/CFG1 • Classic Auth • DESFire"]
        REC["AuthorizedRecoveryEngine\n5-Tier Recovery Classification"]
        DIAG["DiagnosticsEngine\nRule Runner & Latency Analysis"]
        DIAG --> DET & NDEF & MEM & SEC & REC
    end

    subgraph HW["Hardware & Transport Layer"]
        NFC_R["AndroidNfcTagReader\nNfcA/B/F/V • IsoDep • Mifare • Ndef"]
        NFC_W["AndroidNfcTagWriter\nPre-Validation + Post-Verify"]
        APDU["ApduEngine\nISO 7816-4 Safe Read-Only Transceive"]
        HAL["ExternalHardwareManager HAL\nUSB Host OTG (CCID/CDC/UART) • Bluetooth"]
        SIM["SimulatedTagProfiles\n8 Labeled Dev Simulation Tags"]
    end

    subgraph DATA["Encrypted Offline Persistence & Maintenance"]
        REPO["ScanHistoryRepository"]
        KS["KeystoreCryptoManager\nAndroidKeyStore AES-256-GCM"]
        ROOM["NfcXDatabase (Room + KSP)"]
        DS["SettingsRepository (DataStore)"]
        EXP["ReportExporter\nSanitized JSON • CSV • PDF"]
        WM["HistoryRetentionWorker (WorkManager)"]
        REPO --> KS & ROOM
        WM --> REPO
    end

    VM --> DIAG & NFC_R & NFC_W & APDU & HAL & SIM & REPO & DS & EXP
```

---

## 🚀 Core Capabilities

### 1. 📡 Real-Time NFC Scanner & Diagnostics
- Uses real Android `NfcAdapter.enableReaderMode()` (flags for `NFC_A`, `NFC_B`, `NFC_F`, `NFC_V`) with `ACTION_TECH_DISCOVERED` / `ACTION_TAG_DISCOVERED` intent fallback.
- Live animated 13.56 MHz RF field pulse indicator, real transceive latency telemetry (`ms`), automatic protocol pills, decoded NDEF records, and raw hex viewer.
- Safe **Read-Only Mode** enabled by default.

### 2. 🧬 Intelligent NFC Detection Engine
Modular rule pipeline (`domain/detection/`) evaluating every tag transparently:

```mermaid
flowchart LR
    RAW["RawTagSnapshot\nUID • ATQA • SAK • ATS • GET_VERSION • NFC-B • Pages"] --> UID["IsoManufacturerRegistry\nISO 7816-6 + Random UID 0x08"]
    UID --> R1["NtagSeriesRule\nNTAG213 / 215 / 216 / I2C"]
    UID --> R2["MifareFamilyRule\nClassic / Plus / Ultralight / DESFire"]
    UID --> R3["Iso14443BRule\nPUPI • AFI • FSC • FWI • ISO-DEP"]
    UID --> R4["MultiProtocolFallbackRule\nType 1 Topaz • FeliCa • ISO 15693"]
    R1 & R2 & R3 & R4 --> SCORE["ConfidenceScorer\nBase + HW Proof + Consistency - Anomaly Penalties"]
    SCORE --> OUT["ChipIdentification\nCONFIRMED | PROBABLE | LOW | UNKNOWN"]
```

| Confidence Tier | Score | Requirements |
| :--- | :---: | :--- |
| **`CONFIRMED`** | `85–100%` | Hardware-confirmed protocol response (e.g. NXP `GET_VERSION 0x60`, DESFire `90 60`, ISO 15693 `0x2B`) **AND** zero fingerprint discrepancies. *Note: protocol confirmation is not cryptographic proof of genuine silicon; genuine silicon verification requires ECC `READ_SIG (0x3C)` + vendor public-key verification.* |
| **`PROBABLE`** | `60–84%` | Matched via ATQA/SAK, Capability Container, or Android tech adapter alone — or capped at `82%` when a fingerprint discrepancy is flagged (e.g. mismatched CC vs `GET_VERSION` or non-NXP UID on NTAG). Discrepancies are diagnostic evidence, not proof of cloning. |
| **`LOW_CONFIDENCE`** | `30–59%` | Partial RF response or conflicting metadata. |
| **`UNKNOWN`** | `0–29%` | Generic RF carrier without identifying parameters. |

### 3. 🧩 Memory Analysis Studio & Scan Diffing
- Interactive color-coded visual memory heatmap (UID, Static/Dynamic Lock, Capability Container, User Data, Config, Write-Only `PWD`/`PACK`).
- Hexadecimal + ASCII page/block inspector with per-region `Read` and `Write` permission badges.
- **Authorized Scan Comparison**: Load any baseline from History to diff two scans page-by-page.
- **Sanitized Multi-Format Export**: Generates **JSON**, **CSV** (with formula-injection neutralization), and **PDF** (`android.graphics.pdf.PdfDocument`) reports shared via scoped `FileProvider`.

### 4. 🔐 Security Configuration Analyzer
- **NTAG213 / NTAG215 / NTAG216**: Inspects documented `Page 2` Static Lock bytes, Dynamic Lock bytes (`P40`/`P130`/`P226`), `CFG0` (`AUTH0`), and `CFG1` (`ACCESS`: `PROT`, `CFGLCK`, `AUTHLIM`).
- **MIFARE Classic**: Reports native Android chipset support and sector-level Key A / Key B authentication architecture without unauthorized key recovery.
- **MIFARE DESFire**: Reports ISO 14443-4 smart-card posture, AES/3DES mutual authentication architecture, and public NDEF AID availability.
- Explicitly lists **unavailable or write-only hardware metadata** so nothing is hidden or guessed.

### 5. 🛠️ Authorized Recovery Assistant
Classifies every scanned tag into one of five transparent states:

| Classification | What It Means | Authorized Action |
| :--- | :--- | :--- |
| 🟢 **Recoverable Configuration** | Clear lock bits & open access | Reformat, write NDEF, or configure owner password in Tag Explorer. |
| 🔵 **Credential-Dependent Access** | Protected by `PWD_AUTH`, sector keys, or DESFire AES keys | Authenticate with legitimate owner/issuer credentials or request issuer reissuance. |
| 🔴 **Irreversible Hardware Configuration** | One-time programmable (OTP) static/dynamic/config lock bits blown | Assess remaining readable capacity for read-only use, or migrate to a new tag. |
| 🟠 **Unsupported Recovery** | Chip family lacks documented Android reset path | Consult manufacturer datasheet or desktop/USB reader tooling. |
| ⚪ **Unknown Security Status** | Config pages unreadable or RF frame incomplete | Re-align tag over NFC antenna or inspect via USB CCID reader. |

### 6. ✍️ Authorized NFC Tag Management Studio
For tags you own and are authorized to configure (after disarming Read-Only Safe Mode):
- Write verified **Text**, **Website/URI**, **Contact (vCard)**, **Wi-Fi (WSC TLV)**, and **Android App Launch (AAR)** records.
- **Format to Empty NDEF**, configure **NTAG21x 32-bit Password + 16-bit PACK + AUTH0**, or apply **Permanent Read-Only Lock** (`Ndef.makeReadOnly()`).
- Enforces **pre-operation capacity/writability/CFGLCK validation**, **destructive warning confirmation dialogs**, **per-page NTAG21x ACK (`0x0A`) vs NACK (`0x00`/`0x01`/`0x04`/`0x05`) validation** that stops immediately on failure, **post-operation `CFG0` (`AUTH0`) + `CFG1` (`ACCESS PROT`) read-back verification**, and distinct reporting for **`Complete Success`**, **`Partial Configuration`**, **`Aborted Before Write`**, and **`Failed`**.

### 7. 🔬 Protocol Research Laboratory & Safe APDU Inspector
- Educational deep-dives across **13.56 MHz Modulation**, **Anti-Collision & Cascade Levels**, **ISO 14443-4**, **ISO 15693**, **NDEF Framing**, **ISO 7816-4 APDUs**, and **Contactless Cryptography**.
- **Safe APDU Inspector (Strict Default-Deny Allowlist)**: Curated read-only presets (`Select NDEF AID`, `Select EF.CC`, `READ BINARY`, `DESFire GET_VERSION`, `DESFire Additional Frame 90 AF`, `2PAY.SYS.DDF01`), ISO 7816-4 Case 1–4S `CLA`/`INS`/`P1`/`P2`/`Lc`/`Le` structural parser, `SW1/SW2` status-word decoder, and a **default-deny allowlist** that rejects any unknown or write/key-modifying APDU by default.

---

## 🔌 External Hardware Compatibility Matrix

<div align="center">
<img src="app/src/main/res/drawable/img_hardware_lab_1797161604013.jpg" alt="NFC-X Hardware Lab Bench" width="84%" style="border-radius: 14px;" />
</div>

<br />

`ExternalHardwareManager` enumerates live Android USB Host OTG (`UsbManager`) and paired Bluetooth (`BluetoothManager`) devices through pluggable `ExternalNfcReaderDriver` adapters with an explicit **4-stage lifecycle** (`Detected` → `Permission Granted` → `Protocol Initialized` → `Operational`) backed by real `UsbCcidTransport` (USB-IF CCID Rev 1.1 bulk framing) and `Pn532HsuTransport` (NXP PN532 115200-baud HSU framing):

| Reader Family | Interface | USB VID / PID / Class | Implemented Transport | Current Maturity |
| :--- | :--- | :--- | :--- | :--- |
| **ACS ACR122U** | USB OTG CCID | `0x072F` / `0x2200` | `UsbCcidTransport` (`GetSlotStatus`, `IccPowerOn`, `XfrBlock`) | Live CCID bulk probe & ATR ready (some phones need powered hub) |
| **ACS ACR1252U** | USB OTG CCID | `0x072F` / `0x223B` | `UsbCcidTransport` (`GetSlotStatus`, `IccPowerOn`, `XfrBlock`) | Live CCID bulk probe & ATR ready |
| **NXP PN532** | USB-UART OTG | `CP210x` / `FT232R` / `CH340` | `Pn532HsuTransport` (115200 baud, `GetFirmwareVersion`, `SAMConfiguration`, `InListPassiveTarget`) | Live HSU firmware & SAM handshake ready |
| **Proxmark3** | USB CDC-ACM | `0x9AC4:0x4B8F` / `0x2D2D:0x504D` | USB CDC interface claim & diagnostics | Interface detection active; full NG framing scheduled in P5 |
| **Generic USB CCID** | USB OTG CCID | USB Class `0x0B` | `UsbCcidTransport` (CCID Rev 1.1) | Live CCID bulk probe ready |
| **Bluetooth / BLE NFC** | BLE GATT / SPP | Paired BT Device | `BluetoothManager` bonded discovery | Reported as `Permission Granted` until vendor GATT profile added |

---

## 📱 Screens & User Experience

All **10 screens** share a technical blueprint grid canvas, `48.dp+` accessible touch targets, meaningful content descriptions, and `Modifier.testTag` hooks:

1. **Dashboard** — Hardware status, hero visual, stats strip, last scan, external reader status, recent rules & module launcher.
2. **Scanner** — Animated RF field radar, Read-Only toggle, live tag readout, NDEF & hex viewer, Developer Simulation Lab.
3. **Tag Explorer** — Chip classification evidence, decoded ISO 14443-A/B registers, confidence score breakdown & Tag Management Studio.
4. **Memory Studio** — Visual memory heatmap, page/block Hex+ASCII table, Scan Diff comparison & JSON/CSV/PDF export.
5. **Security Analyzer** — NTAG21x register decoder, lock bit analysis, crypto posture & unavailable metadata audit.
6. **Recovery Assistant** — 5-category verdict, forgotten password guide, permanent lock usability & issuer recovery steps.
7. **Hardware Lab** — USB OTG / Bluetooth bus scanner, runtime permission flow & external reader compatibility cards.
8. **Protocol Lab** — Filterable RF/ISO/NDEF/Crypto curriculum & live Safe APDU Inspector.
9. **History** — Searchable encrypted Room scan archive with Inspect, Compare, JSON Import & Delete controls.
10. **Settings** — Read-Only Safe Mode, Keystore encryption toggle, UID export masking, WorkManager retention schedule (`7/30/90` days) & privacy audit.

---

## 🔒 Security & Privacy Architecture

- **Hardware-Backed Local Vault (`KeystoreCryptoManager`)**: Encrypts scan history JSON with **AES-256-GCM** (`AES/GCM/NoPadding`) backed by `AndroidKeyStore` and a randomized 96-bit IV per record.
- **Zero-Network & Zero-Cloud-Backup**: No `INTERNET` permission is declared, `android:allowBackup="false"` is enforced, and scan data never leaves the device unless explicitly exported by the user.
- **No Credential Storage**: Passwords, `PWD`/`PACK` bytes, Wi-Fi passphrases, and sector keys are never written to Room, logs, or exported reports.
- **Hardened Import / Export (`ReportExporter`)**:
  - Neutralizes CSV spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`).
  - Enforces canonical directory confinement (`cacheDir/exports/`) and non-exported `FileProvider` URIs.
  - Validates imported JSON files against a strict `512 KB` ceiling and typed schema.

<details>
<summary><strong>📋 AndroidManifest Permissions & Hardware Features</strong></summary>

| Permission / Feature | Type | Purpose |
| :--- | :--- | :--- |
| `android.permission.NFC` | Normal (Install-time) | Core Android NFC tag discovery & transceive |
| `android.permission.VIBRATE` | Normal (Install-time) | Subtle haptic confirmation on tag scan |
| `android.permission.BLUETOOTH_CONNECT` | Runtime (API 31+) | Discover paired Bluetooth external NFC readers |
| `android.permission.BLUETOOTH_SCAN` (`neverForLocation`) | Runtime (API 31+) | Scan nearby BLE NFC readers without requesting Location |
| `android.hardware.nfc` (`required="false"`) | Optional Feature | Enables installation on tablets/devices using USB/BT readers or Protocol Lab |
| `android.hardware.usb.host` (`required="false"`) | Optional Feature | External USB OTG CCID / PN532 / Proxmark3 readers |

</details>

<details>
<summary><strong>🗄️ Room Database Schema (<code>scan_history</code>)</strong></summary>

| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` (PK) | `TEXT` | UUID report identifier |
| `timestampMillis` | `INTEGER` | UTC epoch scan timestamp (used by WorkManager retention worker) |
| `uidDisplay` | `TEXT` | Formatted tag UID |
| `chipDisplayName` | `TEXT` | Classified chip family & confirmed/probable status |
| `technologySummary` | `TEXT` | Detected Android NFC tech adapters |
| `confidenceLabel` | `TEXT` | Confidence tier and numeric score (`0–100%`) |
| `accessibleMemorySummary` | `TEXT` | Accessible vs total byte capacity |
| `ndefSummaryText` | `TEXT` | Redacted summary of NDEF record count & primary type |
| `securitySummaryText` | `TEXT` | Overall security posture |
| `readerType` | `TEXT` | Internal NFC, USB OTG, Bluetooth, or Dev Simulation Lab |
| `diagnosticsPassCount` / `TotalCount` | `INTEGER` | Rule-based diagnostics pass ratio |
| `isEncrypted` | `INTEGER` | `1` when AES-256-GCM encrypted |
| `payloadData` / `ivBase64` | `TEXT` | Base64 AES-GCM ciphertext + 96-bit IV (never contains passwords/keys) |

</details>

---

## 🛠️ Technology Stack

- **Language & Async**: Kotlin, Coroutines, StateFlow & Flow
- **UI**: Jetpack Compose, Material 3, Navigation Compose (`@Serializable` type-safe routes), bundled `Space Grotesk`, `Inter`, and `JetBrains Mono` fonts
- **Persistence & Background**: Room (KSP), Jetpack DataStore Preferences, WorkManager (`HistoryRetentionWorker`), Kotlinx Serialization JSON
- **Android Hardware & Security**: `android.nfc.*`, `android.hardware.usb.*`, `android.bluetooth.*`, `AndroidKeyStore`, `PdfDocument`, `FileProvider`
- **Testing**: JUnit 4, Kotlin Coroutines Test, Robolectric, Jetpack Compose UI Test

---

## 🧪 Build & Installation

### Requirements
- **Android Studio** (Ladybug / Meerkat or newer)
- **JDK 11+** & **Android SDK 36** (`minSdk 24`, `targetSdk 36`)

### 1. Build Debug APK
```bash
./gradlew :app:assembleDebug
```
The compiled APK is output to `app/build/outputs/apk/debug/`.

### 2. Run Automated Test Suites
```bash
# Fast JVM unit tests: Detection Engine, Allowlist APDU, NTAG ACK/NACK Validation,
# USB CCID & PN532 HSU Transports, NDEF, Memory Diff, Security, Recovery, Crypto & Sanitization
./gradlew :app:testDebugUnitTest \
  --tests "com.example.nfcx.HardenedProtocolAndTransportTest" \
  --tests "com.example.nfcx.IntelligentNfcDetectionEngineTest" \
  --tests "com.example.nfcx.NfcEngineUnitTest" \
  --tests "com.example.nfcx.SecurityAndReportExporterTest"

# Full JVM + Robolectric Repository, Hardware HAL, ViewModel & Compose UI test suite
./gradlew :app:testDebugUnitTest
```

### 3. Testing Without Physical NFC Hardware
No NFC tag on your desk? Open **Scanner → Developer Simulation Tag Environment** to launch 8 clearly badged `DEV SIMULATION` profiles:
- `NTAG215 — Password-Protected` (`AUTH0=16`, `PROT=1`, `AUTHLIM=3`)
- `NTAG213 — Permanently Locked` (Static & Dynamic OTP locks active)
- `NTAG213 — Open Programmable` (Multi-record Text + URI NDEF)
- `MIFARE Classic 1K — Access Card` (16 sectors auth-gated, probable SAK `0x08`)
- `MIFARE DESFire EV2 — ISO-DEP` (Protocol-confirmed DESFire `GET_VERSION`, Type 4 NDEF)
- `ISO 15693 — ICODE SLIX` (NFC-V vicinity 28 blocks)
- `ISO 14443-4B — Smart Card` (NFC-B PUPI, AFI & 256B FSC Protocol Info)
- `MIFARE Ultralight C — 3DES Type 2` (192B probable Ultralight C)

---

## 📋 Physical Hardware Validation Matrix

Because Android NFC controllers (NXP, Broadcom, STMicroelectronics) differ in proprietary tag support and RF timing, physical validation should be tracked across real tags and multiple handset controllers:

| Tag Family | Protocol / Tech | NXP NFC Controller (Pixel/Xiaomi/OnePlus) | STMicro / Samsung NFC | Broadcom NFC | Expected NFC-X Behavior |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **NTAG213 / 215 / 216** | ISO 14443-3A (`NfcA`) | `GET_VERSION` + Full Page Dump | `GET_VERSION` + Full Page Dump | `GET_VERSION` + Full Page Dump | Protocol-confirmed via `0x60`; `CFG0`/`CFG1` decoded; `PWD`/`PACK` write-only |
| **MIFARE Classic 1K / 4K** | Proprietary (`MifareClassic`) | Native `MifareClassic` supported | Varies by model | Often `NfcA` only | Always classified **Probable** (`SAK` alone is non-unique); sectors auth-gated |
| **MIFARE Ultralight / C / EV1** | ISO 14443-3A (`MifareUltralight`) | Full Type 2 read | Full Type 2 read | Full Type 2 read | EV1 protocol-confirmed via `0x60`; Original/C classified Probable |
| **MIFARE DESFire EV1/EV2/EV3** | ISO 14443-4 (`IsoDep`) | `90 60` + Type 4 NDEF | `90 60` + Type 4 NDEF | `90 60` + Type 4 NDEF | Protocol-confirmed via wrapped `GET_VERSION`; private files remain encrypted |
| **ISO 15693 (ICODE SLIX)** | NFC-V (`NfcV`) | `0x2B` SysInfo + Blocks | `0x2B` SysInfo + Blocks | `0x2B` SysInfo + Blocks | Block geometry & accessible blocks mapped; locked blocks flagged |
| **ISO 14443-4B** | NFC-B (`NfcB` + `IsoDep`) | PUPI, AFI, FSC, FWI | PUPI, AFI, FSC, FWI | PUPI, AFI, FSC, FWI | Protocol Info decoded; ISO 7816-4 read-only allowlist active |

---

## ⚠️ Technical Limitations & Transparency

NFC-X Advanced is intentionally transparent about hardware, OS, and cryptographic boundaries:

- **Forgotten Passwords & Lost Keys**: NXP NTAG21x `PWD`/`PACK`, MIFARE Classic sector keys, and DESFire AES/3DES master keys have no manufacturer backdoor. If owner credentials are lost, the protected memory cannot be legitimately unlocked without issuer reissuance.
- **Permanent Hardware Lock Bits**: Static lock bytes, dynamic lock bytes, `CFGLCK`, and `Ndef.makeReadOnly()` blow one-time programmable (OTP) fuses in silicon and can **never** be reversed by any software.
- **Encrypted Access, Payment & Transit Cards**: Commercial access badges, EMV payment cards, and transit smart cards protect private data with hardware-enforced cryptography. NFC-X only inspects public anti-collision metadata and non-privileged read-only endpoints.
- **125 kHz LF RFID Limitation**: Built-in Android NFC radios operate exclusively at **13.56 MHz (HF)**. Inspecting 125 kHz LF transponders (EM4100, HID Prox, T5577) physically requires an external LF reader such as a Proxmark3.
- **Android HCE Limitations**: Android Host Card Emulation (HCE) only emulates ISO 14443-4 (`ISO-DEP`) AID-routed smart-card applications with randomized UIDs; it cannot replace legacy UID-only access badges or proprietary MIFARE Classic cards.
- **External Reader Driver Stages**: USB CCID (`UsbCcidTransport`) and NXP PN532 HSU (`Pn532HsuTransport`) protocol handshakes are implemented; Proxmark3 NG packet framing and vendor-specific Bluetooth GATT APDU tunnels are tracked in the roadmap and honestly reported by stage (`Detected` → `Permission Granted` → `Protocol Initialized` → `Operational`).

---

## 🧭 Development Roadmap

| Phase | Scope | Status |
| :---: | :--- | :---: |
| **P0** | Strict default-deny APDU allowlist (`CLA`/`INS`/`P1`/`P2` + Case 1–4 length validation) & NTAG21x per-write ACK/NACK verification with `PARTIAL_CONFIGURATION` reporting | ✅ Completed |
| **P1** | Hardware-confirmed protocol response vs cryptographic silicon authenticity clarity & discrepancy evidence terminology | ✅ Completed |
| **P2** | Real USB CCID Rev 1.1 bulk transport (`GetSlotStatus`/`IccPowerOn`/`XfrBlock`), NXP PN532 HSU framing (`GetFirmwareVersion`/`SAMConfiguration`), and 4-stage external reader lifecycle | ✅ Completed |
| **P3** | Real-device physical test matrix validation across NXP/Broadcom/ST Android NFC controllers & tag families | 🔜 Planned |
| **P4** | Optional NXP ECC originality signature (`READ_SIG 0x3C`) verification against documented public keys | 🔜 Planned |
| **P5** | Full Proxmark3 CDC-NG telemetry framing & vendor Bluetooth GATT profiles (e.g. ACR1255U-J1) | 🔜 Planned |
| **P6** | Extended ISO 7816-4 diagnostic suites & signed offline diagnostic archive export | 🔜 Planned |

---

## ⚖️ Ethical Boundaries & Authorized Use

> **NFC-X Advanced** is engineered exclusively for lawful RF diagnostics, protocol education, hardware compatibility testing, and management of NFC tags you own or are explicitly authorized to administer.
>
> This application **strictly prohibits and excludes**:
> - Password brute-forcing or dictionary attacks
> - Unauthorized key extraction or darkside/nested MIFARE attacks
> - Cryptographic bypasses or authentication circumvention
> - Replay attacks or access-card cloning
