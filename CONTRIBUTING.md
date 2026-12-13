# Contributing to NFC-X Advanced

Thank you for helping validate and improve **NFC-X Advanced**! Because real-world NFC behavior depends heavily on handset controllers (NXP, STMicroelectronics, Broadcom) and physical tag silicon, field validation reports and domain-engine tests are the highest-value contributions.

## Ethical & Scope Rules (Non-Negotiable)

Pull requests **must** stay within lawful diagnostics, education, and authorized tag management:
- **Allowed**: Chip identification rules, datasheet register decoders, read-only protocol diagnostics, safer write verification, USB CCID / PN532 / BLE reader driver fixes, privacy-preserving local analytics, unit tests, and real-device test matrix logs.
- **Prohibited**: Password brute-forcing, dictionary attacks, MIFARE Classic key recovery/darkside/nested attacks, cryptographic bypasses, replay tools, UID-cloning ("magic card") workflows, or adding network/cloud tracking SDKs.

## Submitting Physical Device & Tag Validation Reports

If you test NFC-X Advanced on physical hardware, please open an issue or PR updating the **Tested Devices & Tags Matrix** in `README.md` with:
1. Phone model, Android version, and NFC controller (if known)
2. Tag family tested (e.g., NTAG213, NTAG215, MIFARE Classic 1K, DESFire EV2, ICODE SLIX)
3. Observed Confidence Tier & Evidence Trail (mask UIDs before sharing!)
4. Whether external USB OTG hardware (e.g., ACR122U / ACR1252U / PN532) required a powered hub and what lifecycle stage it reached (`Detected` → `Permission Granted` → `Protocol Initialized` → `Operational`)

## Development & Testing Workflow

1. Keep `minSdk 24` compatibility and zero `INTERNET` permissions.
2. Add or update pure-JVM JUnit 4 unit tests under `app/src/test/java/com/example/nfcx/` for any change to detection rules, lock decoding, NDEF parsing, APDU allowlists, or telemetry aggregation.
3. Verify compilation and pure-JVM unit tests before opening a PR:
   ```bash
   ./gradlew :app:assembleDebug
   ./gradlew :app:testDebugUnitTest \
     --tests "com.example.nfcx.LockBitAndRecoveryIntelligenceTest" \
     --tests "com.example.nfcx.HardenedProtocolAndTransportTest" \
     --tests "com.example.nfcx.IntelligentNfcDetectionEngineTest" \
     --tests "com.example.nfcx.NfcEngineUnitTest" \
     --tests "com.example.nfcx.SecurityAndReportExporterTest" \
     --tests "com.example.nfcx.OfflineTelemetryAndCrashTest"
   ```
4. Never commit API keys, signing keystores, or unmasked personal access-card UIDs.
