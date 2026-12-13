package com.example.nfcx.nfc

import com.example.nfcx.domain.model.NfcTechnology
import com.example.nfcx.domain.model.RawTagSnapshot

/**
 * Developer Simulation Lab profiles for testing diagnostics, memory maps, security analysis,
 * NDEF parsing, and authorized recovery workflows when physical NFC hardware is unavailable.
 * Every profile sets isSimulated = true so the UI clearly distinguishes it from live hardware.
 */
object SimulatedTagProfiles {

    data class SimulationProfile(
        val id: String,
        val title: String,
        val subtitle: String,
        val snapshot: RawTagSnapshot
    )

    val allProfiles: List<SimulationProfile> = listOf(
        SimulationProfile(
            id = "sim_ntag215_pwd",
            title = "NTAG215 — Password-Protected",
            subtitle = "Confirmed GET_VERSION • AUTH0=Page 16 • Writable URI + Text",
            snapshot = buildNtag215PasswordProtected()
        ),
        SimulationProfile(
            id = "sim_ntag213_locked",
            title = "NTAG213 — Permanently Locked",
            subtitle = "Static & Dynamic OTP Locks Set • Read-Only NDEF URL",
            snapshot = buildNtag213PermanentlyLocked()
        ),
        SimulationProfile(
            id = "sim_ntag213_open",
            title = "NTAG213 — Open Programmable",
            subtitle = "Clear Locks • AUTH0=0xFF • Wi-Fi + AAR NDEF",
            snapshot = buildNtag213OpenProgrammable()
        ),
        SimulationProfile(
            id = "sim_mifare_classic",
            title = "MIFARE Classic 1K — Access Card",
            subtitle = "Probable SAK=08 • 16 Sectors Auth-Gated (No Key Recovery)",
            snapshot = buildMifareClassic1k()
        ),
        SimulationProfile(
            id = "sim_desfire_ev2",
            title = "MIFARE DESFire EV2 — ISO-DEP",
            subtitle = "Confirmed DESFire GET_VERSION • AES-128 Smart Card",
            snapshot = buildDesfireEv2()
        ),
        SimulationProfile(
            id = "sim_iso15693_slix",
            title = "ISO 15693 — ICODE SLIX (Type 5)",
            subtitle = "NFC-V Vicinity Tag • 28 Blocks • Inventory Telemetry",
            snapshot = buildIso15693Slix()
        ),
        SimulationProfile(
            id = "sim_iso14443b_card",
            title = "ISO 14443-4B — Smart Card (NFC-B)",
            subtitle = "NFC-B PUPI + Protocol Info (256B FSC, ISO-DEP Active)",
            snapshot = buildIso14443BCard()
        ),
        SimulationProfile(
            id = "sim_ultralight_c",
            title = "MIFARE Ultralight C — 3DES Type 2",
            subtitle = "Probable Type 2 (No GET_VERSION) • 192B • 3DES Auth Capable",
            snapshot = buildUltralightC()
        )
    )

    private fun buildNtag215PasswordProtected(): RawTagSnapshot {
        // NDEF URI record: https://nfcx.lab/diagnostics
        val ndefHex = "D1 01 15 55 04 6E 66 63 78 2E 6C 61 62 2F 64 69 61 67 6E 6F 73 74 69 63 73"
        val pages = mutableMapOf(
            0 to "04 A3 4F 88",
            1 to "2C 5E 80 19",
            2 to "B4 48 00 00",
            3 to "E1 10 3E 00",
            4 to "03 19 D1 01",
            5 to "15 55 04 6E",
            6 to "66 63 78 2E",
            7 to "6C 61 62 2F",
            8 to "64 69 61 67",
            9 to "6E 6F 73 74",
            10 to "69 63 73 FE",
            11 to "00 00 00 00",
            12 to "00 00 00 00",
            13 to "00 00 00 00",
            14 to "00 00 00 00",
            15 to "00 00 00 00",
            130 to "00 00 00 BD",
            // CFG0: AUTH0 = 0x10 (Page 16)
            131 to "04 00 00 10",
            // CFG1: ACCESS = 0x83 (PROT=1 read+write protected, AUTHLIM=3)
            132 to "83 05 00 00"
        )
        val unreadable = (16..129).toSet() + setOf(133, 134)
        return RawTagSnapshot(
            uidHex = "04:A3:4F:2C:5E:80:19",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT, NfcTechnology.NDEF),
            atqaHex = "0044",
            sakHex = "00",
            getVersionHex = "00 04 04 02 01 00 11 03",
            mifareUltralightType = 1,
            ndefRawBytesHex = ndefHex,
            ndefMaxSizeBytes = 504,
            ndefIsWritable = true,
            ndefCanMakeReadOnly = true,
            ndefTypeName = "org.nfcforum.ndef.type2",
            readablePages = pages,
            unreadablePages = unreadable,
            maxTransceiveLengthBytes = 253,
            timeoutMs = 618,
            responseTimeMs = 28L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual NFC-A Transponder",
            isSimulated = true
        )
    }

    private fun buildNtag213PermanentlyLocked(): RawTagSnapshot {
        // NDEF Text record ("en" + "Asset #4092 Locked")
        val ndefHex = "D1 01 15 54 02 65 6E 41 73 73 65 74 20 23 34 30 39 32 20 4C 6F 63 6B 65 64"
        val pages = mutableMapOf(
            0 to "04 71 B2 3E",
            1 to "9A 44 81 02",
            2 to "F2 48 FF FF", // Static lock bits permanently set!
            3 to "E1 10 12 0F", // CC byte 3 = 0x0F (read-only)
            4 to "03 19 D1 01",
            5 to "15 54 02 65",
            6 to "6E 41 73 73",
            7 to "65 74 20 23",
            8 to "34 30 39 32",
            9 to "20 4C 6F 63",
            10 to "6B 65 64 FE",
            40 to "FF FF 0F BD", // Dynamic locks permanently set!
            41 to "04 00 00 FF",
            42 to "40 05 00 00"  // CFGLCK=1
        )
        for (p in 11..39) pages[p] = "00 00 00 00"
        return RawTagSnapshot(
            uidHex = "04:71:B2:9A:44:81:02",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT, NfcTechnology.NDEF),
            atqaHex = "0044",
            sakHex = "00",
            getVersionHex = "00 04 04 02 01 00 0F 03",
            mifareUltralightType = 1,
            ndefRawBytesHex = ndefHex,
            ndefMaxSizeBytes = 137,
            ndefIsWritable = false,
            ndefCanMakeReadOnly = false,
            ndefTypeName = "org.nfcforum.ndef.type2",
            readablePages = pages,
            unreadablePages = setOf(43, 44),
            maxTransceiveLengthBytes = 253,
            timeoutMs = 618,
            responseTimeMs = 21L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual NFC-A Transponder",
            isSimulated = true
        )
    }

    private fun buildNtag213OpenProgrammable(): RawTagSnapshot {
        // NDEF Multi-record: Text ("en" "Lab Bench 01") + URI ("https://example.org")
        val ndefHex = "91 01 0F 54 02 65 6E 4C 61 62 20 42 65 6E 63 68 20 30 31 51 01 0C 55 04 65 78 61 6D 70 6C 65 2E 6F 72 67"
        val pages = mutableMapOf(
            0 to "04 12 88 C1",
            1 to "4F 10 80 33",
            2 to "E1 48 00 00",
            3 to "E1 10 12 00",
            4 to "03 23 91 01",
            5 to "0F 54 02 65",
            6 to "6E 4C 61 62",
            7 to "20 42 65 6E",
            8 to "63 68 20 30",
            9 to "31 51 01 0C",
            10 to "55 04 65 78",
            11 to "61 6D 70 6C",
            12 to "65 2E 6F 72",
            13 to "67 FE 00 00",
            40 to "00 00 00 BD",
            41 to "04 00 00 FF",
            42 to "00 05 00 00"
        )
        for (p in 14..39) pages[p] = "00 00 00 00"
        return RawTagSnapshot(
            uidHex = "04:12:88:4F:10:80:33",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT, NfcTechnology.NDEF),
            atqaHex = "0044",
            sakHex = "00",
            getVersionHex = "00 04 04 02 01 00 0F 03",
            mifareUltralightType = 1,
            ndefRawBytesHex = ndefHex,
            ndefMaxSizeBytes = 137,
            ndefIsWritable = true,
            ndefCanMakeReadOnly = true,
            ndefTypeName = "org.nfcforum.ndef.type2",
            readablePages = pages,
            unreadablePages = setOf(43, 44),
            maxTransceiveLengthBytes = 253,
            timeoutMs = 618,
            responseTimeMs = 19L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual NFC-A Transponder",
            isSimulated = true
        )
    }

    private fun buildMifareClassic1k(): RawTagSnapshot {
        return RawTagSnapshot(
            uidHex = "A4:5C:91:08",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_CLASSIC),
            atqaHex = "0004",
            sakHex = "08",
            mifareClassicSectorCount = 16,
            mifareClassicBlockCount = 64,
            mifareClassicSizeBytes = 1024,
            readablePages = emptyMap(),
            unreadablePages = (0 until 64).toSet(),
            maxTransceiveLengthBytes = 253,
            timeoutMs = 618,
            responseTimeMs = 34L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual MIFARE Classic Controller",
            isSimulated = true
        )
    }

    private fun buildDesfireEv2(): RawTagSnapshot {
        val ndefHex = "D1 01 13 55 04 61 63 63 65 73 73 2E 63 6F 72 70 2E 6C 6F 63 61 6C"
        return RawTagSnapshot(
            uidHex = "04:88:1C:92:54:60:80",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.ISO_DEP, NfcTechnology.NDEF),
            atqaHex = "0344",
            sakHex = "20",
            atsHex = "06 75 77 81 02 80",
            desfireVersionHex = "04 01 01 12 00 1A 05",
            ndefAppSelectable = true,
            ndefRawBytesHex = ndefHex,
            ndefMaxSizeBytes = 4096,
            ndefIsWritable = false,
            ndefCanMakeReadOnly = false,
            ndefTypeName = "org.nfcforum.ndef.type4",
            maxTransceiveLengthBytes = 261,
            timeoutMs = 309,
            responseTimeMs = 42L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual ISO-DEP Smart Card",
            isSimulated = true
        )
    }

    private fun buildIso15693Slix(): RawTagSnapshot {
        val pages = mutableMapOf(
            0 to "E1 40 0E 00",
            1 to "03 0B D1 01",
            2 to "07 54 02 65",
            3 to "6E 53 4C 49",
            4 to "58 FE 00 00"
        )
        for (b in 5 until 28) pages[b] = "00 00 00 00"
        return RawTagSnapshot(
            uidHex = "E0:04:01:50:7A:91:2C:11",
            techList = listOf(NfcTechnology.NFC_V, NfcTechnology.NDEF),
            iso15693DsfIdHex = "00",
            iso15693ResponseFlagsHex = "00",
            iso15693BlockCount = 28,
            iso15693BlockSize = 4,
            ndefRawBytesHex = "D1 01 07 54 02 65 6E 53 4C 49 58",
            ndefMaxSizeBytes = 108,
            ndefIsWritable = true,
            ndefCanMakeReadOnly = true,
            readablePages = pages,
            responseTimeMs = 54L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual ISO 15693 Vicinity Reader",
            isSimulated = true
        )
    }

    private fun buildIso14443BCard(): RawTagSnapshot {
        return RawTagSnapshot(
            uidHex = "9B:42:10:C7",
            techList = listOf(NfcTechnology.NFC_B, NfcTechnology.ISO_DEP),
            nfcBAppDataHex = "00 00 00 01",
            nfcBProtocolInfoHex = "00 81 71",
            maxTransceiveLengthBytes = 256,
            timeoutMs = 309,
            responseTimeMs = 37L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual ISO 14443-B Reader",
            isSimulated = true
        )
    }

    private fun buildUltralightC(): RawTagSnapshot {
        val pages = mutableMapOf(
            0 to "04 6A 11 7B",
            1 to "52 30 80 09",
            2 to "B0 48 00 00",
            3 to "E1 10 10 00",
            4 to "03 0B D1 01",
            5 to "07 54 02 65",
            6 to "6E 55 4C 2D",
            7 to "43 FE 00 00"
        )
        return RawTagSnapshot(
            uidHex = "04:6A:11:52:30:80:09",
            techList = listOf(NfcTechnology.NFC_A, NfcTechnology.MIFARE_ULTRALIGHT, NfcTechnology.NDEF),
            atqaHex = "0044",
            sakHex = "00",
            mifareUltralightType = 2,
            ndefRawBytesHex = "D1 01 07 54 02 65 6E 55 4C 2D 43",
            ndefMaxSizeBytes = 137,
            ndefIsWritable = true,
            ndefCanMakeReadOnly = true,
            readablePages = pages,
            unreadablePages = (44..47).toSet(),
            responseTimeMs = 24L,
            connectionStatus = "Simulated Tag Ready",
            readerType = "Dev Simulation Lab",
            readerName = "Virtual NFC-A Transponder",
            isSimulated = true
        )
    }
}
