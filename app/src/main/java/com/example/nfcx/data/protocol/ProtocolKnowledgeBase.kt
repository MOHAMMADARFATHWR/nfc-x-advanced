package com.example.nfcx.data.protocol

import com.example.nfcx.domain.model.ProtocolArticle

/**
 * Authoritative educational reference content for the NFC-X Protocol Research Laboratory.
 */
object ProtocolKnowledgeBase {

    val categories: List<String> = listOf(
        "All",
        "RF & Framing",
        "ISO Standards",
        "NDEF & APDU",
        "Cryptography"
    )

    val articles: List<ProtocolArticle> = listOf(
        ProtocolArticle(
            id = "rf_modulation",
            category = "RF & Framing",
            title = "13.56 MHz Inductive Coupling & Modulation",
            standardRef = "ISO/IEC 14443-2 / NFC-A, B, F",
            summary = "Near Field Communication operates at 13.56 MHz via magnetic inductive coupling. Readers power passive tags while modulating the carrier field and decoding passive load modulation.",
            keyConcepts = listOf(
                "NFC-A (106 kbps): 100% ASK Modified Miller coding reader-to-tag; 847.5 kHz subcarrier OOK Manchester tag-to-reader.",
                "NFC-B (106 kbps): 10% ASK NRZ-L reader-to-tag; BPSK subcarrier modulation tag-to-reader for smoother continuous power transfer.",
                "NFC-F (212/424 kbps): 8–30% ASK Manchester coding in both directions (JIS X 6319-4 / FeliCa).",
                "Detuning near metallic surfaces shifts coil resonance away from 13.56 MHz and increases transceive latency."
            ),
            frameStructure = "Carrier: fc = 13.56 MHz | Subcarrier: fs = fc / 16 = 847.5 kHz | Bit duration: 128 / fc = 9.44 µs",
            securityNotes = "RF distance-bounding and EV2 proximity checks measure round-trip timing to detect relay attacks."
        ),
        ProtocolArticle(
            id = "anticollision",
            category = "RF & Framing",
            title = "Anti-Collision, Cascade Levels & ATQA/SAK",
            standardRef = "ISO/IEC 14443-3A",
            summary = "Before exchanging application payloads, the reader isolates one transponder in the RF field using bit-oriented anti-collision loops and Cascade Levels (CL1, CL2, CL3).",
            keyConcepts = listOf(
                "REQA (0x26) / WUPA (0x52) wakes tags; tags answer with 2-byte ATQA indicating UID length and bit-frame support.",
                "Cascade Level 1 (0x93) reads 4-byte single UID or Cascade Tag (0x88) + 3 bytes of a 7-byte UID.",
                "SAK (Select Acknowledge) indicates whether cascade is complete (bit 3) and whether ISO-DEP (bit 6 = 0x20) is supported.",
                "ATQA and SAK alone are NEVER proof of silicon authenticity—always corroborate with GET_VERSION or cryptographic signature."
            ),
            frameStructure = "REQA(26h) -> ATQA(2B) -> SEL(93 20) -> UID+BCC -> SEL(93 70 UID) -> SAK(1B)",
            securityNotes = "UIDs and ATQA/SAK values are transmitted in plaintext during anti-collision; UIDs must never be used alone as an authentication secret."
        ),
        ProtocolArticle(
            id = "iso_14443",
            category = "ISO Standards",
            title = "ISO/IEC 14443-4 (ISO-DEP) & Type 4 Tags",
            standardRef = "ISO/IEC 14443-4 / NFC Forum T4T",
            summary = "ISO-DEP adds half-duplex block-level transport with framing, error retransmission, frame waiting time extensions (WTX), and chaining on top of NFC-A or NFC-B.",
            keyConcepts = listOf(
                "RATS (Request for Answer To Select) retrieves ATS specifying FSD/FSC frame sizes and timing parameters (FWI).",
                "Supports I-Blocks (Information / APDU), R-Blocks (ACK/NAK retransmission), and S-Blocks (WTX / DESELECT).",
                "NFC Forum Type 4 Tags expose AID D2760000850101 containing EF.CC (E103) and EF.NDEF (E104)."
            ),
            frameStructure = "[PCB 1B] [CID?] [NAD?] [ISO 7816-4 APDU Payload] [CRC_A 2B]",
            securityNotes = "ISO-DEP transports encrypted APDU sessions (e.g., MIFARE DESFire EV2/EV3, ePassports, EMV)."
        ),
        ProtocolArticle(
            id = "iso_15693",
            category = "ISO Standards",
            title = "ISO/IEC 15693 (NFC-V / Vicinity Type 5)",
            standardRef = "ISO/IEC 15693-2 & 15693-3",
            summary = "Vicinity transponders prioritize extended read range and inventory of multiple tags using slotted ALOHA anti-collision and 64-bit globally unique UIDs starting with 0xE0.",
            keyConcepts = listOf(
                "Supports 1-out-of-4 and 1-out-of-256 Pulse Position Modulation (PPM) from reader to VICC.",
                "GET_SYSTEM_INFORMATION (0x2B) reports DSFID, AFI, block count, and block size.",
                "READ_SINGLE_BLOCK (0x20) and WRITE_SINGLE_BLOCK (0x21) operate on fixed 4-byte or 8-byte blocks."
            ),
            frameStructure = "[Flags 1B] [Cmd 1B] [Optional UID 8B] [Params/Data] [CRC-16 2B]",
            securityNotes = "Block lock bits in ISO 15693 are generally irreversible once set via LOCK_BLOCK (0x22)."
        ),
        ProtocolArticle(
            id = "ndef_spec",
            category = "NDEF & APDU",
            title = "NDEF Message & Record Binary Architecture",
            standardRef = "NFC Forum NDEF 1.0",
            summary = "NFC Data Exchange Format (NDEF) is a lightweight binary envelope that encapsulates typed records (URIs, Text, MIME, Wi-Fi WSC, vCards, Android AARs) across Tag Types 1–5.",
            keyConcepts = listOf(
                "Header Byte bits: MB (Message Begin), ME (Message End), CF (Chunk Flag), SR (Short Record), IL (ID Length), TNF (3-bit Type Name Format).",
                "TNF 0x01 = Well-Known RTD ('T' Text, 'U' URI, 'Sp' Smart Poster); TNF 0x02 = MIME Media; TNF 0x04 = External ('android.com:pkg').",
                "On Type 2 tags, NDEF sits inside TLV 0x03 [Length] [NDEF Bytes] 0xFE Terminator starting at Page 4."
            ),
            frameStructure = "[MB|ME|CF|SR|IL|TNF] [TYPE_LEN 1B] [PAYLOAD_LEN 1B|4B] [ID_LEN?] [TYPE] [ID?] [PAYLOAD]",
            securityNotes = "Always validate NDEF length bounds and sanitize URI/MIME payloads before invoking external handlers."
        ),
        ProtocolArticle(
            id = "apdu_structure",
            category = "NDEF & APDU",
            title = "ISO/IEC 7816-4 Command & Response APDUs",
            standardRef = "ISO/IEC 7816-4",
            summary = "Application Protocol Data Units (APDUs) are structured request/response frames exchanged with smart cards and ISO-DEP transponders.",
            keyConcepts = listOf(
                "Command APDU header: CLA (Class), INS (Instruction), P1 & P2 (Parameters), followed by optional Lc, Data, and Le.",
                "Response APDU: optional response Data bytes terminated by 2-byte Status Word SW1 SW2.",
                "Common SW codes: 9000 Success, 6982 Security Status Not Satisfied, 6A82 File/AID Not Found, 91AF DESFire More Data."
            ),
            frameStructure = "C-APDU: [CLA][INS][P1][P2][Lc?][Data?][Le?]  |  R-APDU: [Data...][SW1][SW2]",
            securityNotes = "NFC-X Protocol Lab permits read-only diagnostic APDUs and blocks destructive/key-change INS bytes."
        ),
        ProtocolArticle(
            id = "crypto_auth",
            category = "Cryptography",
            title = "NFC Security & Cryptographic Authentication",
            standardRef = "NXP NTAG21x / DESFire EV2 / ISO 9798",
            summary = "Contactless security spans lightweight 32-bit passwords on NTAG21x, legacy 48-bit Crypto1 on MIFARE Classic, and modern hardware AES-128 mutual authentication on DESFire EV2/EV3.",
            keyConcepts = listOf(
                "NTAG21x PWD_AUTH (0x1B): 32-bit password verified with 16-bit PACK; not encrypted over RF, controlled by AUTH0, PROT, CFGLCK, and AUTHLIM.",
                "MIFARE Classic: Uses legacy 48-bit Crypto1 per sector; deprecated for high-security access control—migrate to AES smart cards.",
                "MIFARE DESFire EV2/EV3: Hardware AES-128 mutual challenge-response authentication, CMAC integrity, and diversified per-UID session keys."
            ),
            frameStructure = "Mutual Auth: Reader -> Challenge RndB -> Tag Enc(RndB) -> Reader Enc(RndA||RndB') -> Session Key K_ses",
            securityNotes = "Legitimate security diagnostics inspect metadata and configuration posture without attempting brute force or unauthorized key recovery."
        )
    )
}
