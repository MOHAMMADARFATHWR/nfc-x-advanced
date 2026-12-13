# Changelog

All notable changes to **NFC-X Advanced** are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and pre-1.0 Semantic Versioning.

## [0.2.0-beta] - 2026-12-13

### Added
- **Datasheet Bit-Level Lock Decoder (`LockBitDecoder` & `ChipProfileRegistry`)**: Decodes individual Type 2 static and dynamic OTP lock bits (NTAG213, NTAG215, NTAG216, MIFARE Ultralight C, Ultralight EV1), separating block-lock control bits (`BL_*`) and RFU/factory bytes (such as NTAG213 Page 40 `0xBD`) from actual memory page locks.
- **Separated Lock States (`SecurityAnalyzerEngine`)**: Independently reports NDEF write capability (`NdefWriteCapabilityState`), OTP memory locks (`OtpMemoryLockState`), configuration locks (`ConfigLockState`), and password protection so `Ndef.isWritable == false` never produces a false positive for permanent OTP locking.
- **Structured Final Safety Review Modal (`PermanentLockReviewDialog`)**: Displays target chip, UID, affected pages/registers, expected outcome, and irreversible warnings—requiring explicit acknowledgement and typing `"LOCK"` before permanent read-only locking.
- **Read-Only Recovery Intelligence**: Added a 5-row Recovery Capability Matrix, credential modifiability estimate, readable user-byte estimate, replacement chip recommendations, and JSON/PDF Recovery Assessment Report export.
- **Local-First Offline Telemetry & Crash Capture**: Added opt-in Room operational metrics (`diagnostic_events`, zero UIDs/credentials, zero network) and local sanitized crash capture (`OfflineCrashRecorder`) with manual JSON export and one-tap clearing in Settings.
- **Fast-Path Scanner Workflow**: Surfaced Confidence Score + Evidence Trail and 1-tap Memory / Security / Recovery / Write jump controls directly on `ScannerScreen`.
- **Release R8 Hygiene**: Enabled R8 minification and resource shrinking for release builds with keep rules in `app/proguard-rules.pro` for Room, `kotlinx.serialization`, WorkManager, and Android NFC/USB classes.
- **Documentation & Governance**: Added `CHANGELOG.md`, `CONTRIBUTING.md`, honest maturity/limitations matrix, and tool comparisons in `README.md`.

### Changed
- Renamed Android theme style from template `Theme.MyApplication` to `Theme.NfcXAdvanced`.
- Updated `versionCode` to `2` and `versionName` to `0.2.0-beta`.
- Explicitly labeled USB OTG CCID / PN532 HSU transports as **Experimental** and Proxmark3 CDC-NG / vendor BLE GATT as **Planned Roadmap** in both the Hardware Lab UI and `README.md`.
- Extended `AndroidNfcTagWriter` verification to report `COMPLETE_SUCCESS`, `PARTIAL_CONFIGURATION`, `ABORTED_BEFORE_WRITE`, and `FAILED` consistently across write, format, password configuration, and permanent lock paths.

## [0.1.0] - 2026-12-13

### Added
- Initial native Android Kotlin + Jetpack Compose + Material 3 diagnostic workbench across 10 adaptive screens.
- Intelligent NFC Detection Engine supporting ISO 14443-A/B, ISO 15693, FeliCa, NTAG21x, MIFARE Classic/Ultralight/DESFire, and confidence scoring.
- Memory Analysis Studio, Security Analyzer, Authorized Recovery Assistant, Safe APDU Inspector (strict default-deny allowlist), External Reader HAL (`UsbCcidTransport` & `Pn532HsuTransport`), Android Keystore AES-256-GCM encrypted Room history, WorkManager retention cleanup, and sanitized JSON/CSV/PDF exports.
