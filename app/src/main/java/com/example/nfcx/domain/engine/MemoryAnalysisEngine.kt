package com.example.nfcx.domain.engine

import com.example.nfcx.domain.model.ChipFamily
import com.example.nfcx.domain.model.ChipIdentification
import com.example.nfcx.domain.model.MemoryAccessState
import com.example.nfcx.domain.model.MemoryDiffEntry
import com.example.nfcx.domain.model.MemoryLayout
import com.example.nfcx.domain.model.MemoryPage
import com.example.nfcx.domain.model.MemorySectionType
import com.example.nfcx.domain.model.RawTagSnapshot

/**
 * Advanced memory inspection & authorized scan diff engine.
 * Never claims to have read inaccessible memory: unreadable or protected pages are
 * explicitly flagged as PROTECTED_UNREADABLE or WRITE_ONLY.
 */
class MemoryAnalysisEngine {

    fun analyze(snapshot: RawTagSnapshot, chip: ChipIdentification): MemoryLayout {
        return when (chip.chipFamily) {
            ChipFamily.NTAG213 -> buildNtagLayout(snapshot, totalPages = 45, userStart = 4, userEnd = 39, dynLockPage = 40, cfg0Page = 41, cfg1Page = 42, pwdPage = 43, packPage = 44)
            ChipFamily.NTAG215 -> buildNtagLayout(snapshot, totalPages = 135, userStart = 4, userEnd = 129, dynLockPage = 130, cfg0Page = 131, cfg1Page = 132, pwdPage = 133, packPage = 134)
            ChipFamily.NTAG216 -> buildNtagLayout(snapshot, totalPages = 231, userStart = 4, userEnd = 225, dynLockPage = 226, cfg0Page = 227, cfg1Page = 228, pwdPage = 229, packPage = 230)
            ChipFamily.MIFARE_ULTRALIGHT,
            ChipFamily.MIFARE_ULTRALIGHT_C,
            ChipFamily.MIFARE_ULTRALIGHT_EV1,
            ChipFamily.MIFARE_ULTRALIGHT_EV1_128B -> buildUltralightLayout(snapshot, chip.chipFamily)
            ChipFamily.MIFARE_CLASSIC_MINI,
            ChipFamily.MIFARE_CLASSIC_1K,
            ChipFamily.MIFARE_CLASSIC_4K -> buildMifareClassicLayout(snapshot, chip.chipFamily)
            ChipFamily.ISO_15693_SLIX -> buildIso15693Layout(snapshot)
            else -> buildGenericLayout(snapshot, chip)
        }
    }

    private fun buildNtagLayout(
        snapshot: RawTagSnapshot,
        totalPages: Int,
        userStart: Int,
        userEnd: Int,
        dynLockPage: Int,
        cfg0Page: Int,
        cfg1Page: Int,
        pwdPage: Int,
        packPage: Int
    ): MemoryLayout {
        val page2Bytes = snapshot.readablePages[2]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val staticLock0 = page2Bytes?.getOrNull(2)?.toInt()?.and(0xFF) ?: 0
        val staticLock1 = page2Bytes?.getOrNull(3)?.toInt()?.and(0xFF) ?: 0
        val dynLockBytes = snapshot.readablePages[dynLockPage]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val cfg0Bytes = snapshot.readablePages[cfg0Page]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }
        val cfg1Bytes = snapshot.readablePages[cfg1Page]?.let { runCatching { HexUtils.hexToBytes(it) }.getOrNull() }

        val auth0 = cfg0Bytes?.getOrNull(3)?.toInt()?.and(0xFF) ?: 0xFF
        val accessByte = cfg1Bytes?.getOrNull(0)?.toInt()?.and(0xFF) ?: 0x00
        val protReadAndWrite = (accessByte and 0x80) != 0
        val cfgLocked = (accessByte and 0x40) != 0
        val hasDynLocks = dynLockBytes != null && (
            (dynLockBytes.getOrNull(0)?.toInt()?.and(0xFF) ?: 0) != 0 ||
                (dynLockBytes.getOrNull(1)?.toInt()?.and(0xFF) ?: 0) != 0 ||
                (dynLockBytes.getOrNull(2)?.toInt()?.and(0xFF) ?: 0) != 0
            )

        val pages = mutableListOf<MemoryPage>()
        var accessibleBytes = 0
        var inaccessibleCount = 0

        for (p in 0 until totalPages) {
            val rawHex = snapshot.readablePages[p]
            val section = when {
                p <= 1 -> MemorySectionType.UID_MANUFACTURER
                p == 2 -> MemorySectionType.LOCK_BYTES
                p == 3 -> MemorySectionType.CAPABILITY_CONTAINER
                p in userStart..userEnd -> MemorySectionType.USER_MEMORY
                p == dynLockPage -> MemorySectionType.DYNAMIC_LOCK
                p == cfg0Page || p == cfg1Page -> MemorySectionType.CONFIG_PAGE
                else -> MemorySectionType.AUTH_SECRET
            }

            val isStaticallyLocked = when (p) {
                3 -> (staticLock0 and 0x08) != 0
                in 4..7 -> (staticLock0 and (1 shl (p))) != 0
                in 8..15 -> (staticLock1 and (1 shl (p - 8))) != 0
                else -> false
            }

            val isAuthProtected = auth0 < totalPages && p >= auth0
            val readState: MemoryAccessState
            val writeState: MemoryAccessState

            if (p == pwdPage || p == packPage) {
                readState = MemoryAccessState.WRITE_ONLY
                writeState = if (cfgLocked) MemoryAccessState.PERMANENTLY_LOCKED else MemoryAccessState.PASSWORD_PROTECTED
                inaccessibleCount++
            } else if (rawHex != null) {
                accessibleBytes += runCatching { HexUtils.hexToBytes(rawHex).size }.getOrDefault(4)
                readState = MemoryAccessState.READABLE
                writeState = when {
                    p <= 1 -> MemoryAccessState.PERMANENTLY_LOCKED
                    isStaticallyLocked -> MemoryAccessState.PERMANENTLY_LOCKED
                    (p == cfg0Page || p == cfg1Page) && cfgLocked -> MemoryAccessState.PERMANENTLY_LOCKED
                    hasDynLocks && p in 16..userEnd -> MemoryAccessState.PERMANENTLY_LOCKED
                    isAuthProtected -> MemoryAccessState.PASSWORD_PROTECTED
                    snapshot.ndefIsWritable == false && p in userStart..userEnd -> MemoryAccessState.READ_ONLY
                    else -> MemoryAccessState.WRITABLE
                }
            } else {
                inaccessibleCount++
                readState = if (isAuthProtected && protReadAndWrite) {
                    MemoryAccessState.PASSWORD_PROTECTED
                } else {
                    MemoryAccessState.PROTECTED_UNREADABLE
                }
                writeState = if (isAuthProtected) MemoryAccessState.PASSWORD_PROTECTED else MemoryAccessState.UNKNOWN
            }

            val annotation = when (p) {
                0 -> "UID0..2 + BCC0"
                1 -> "UID3..6"
                2 -> "BCC1 + Internal + Static Lock (${HexUtils.bytesToHex(byteArrayOf(staticLock0.toByte(), staticLock1.toByte()))})"
                3 -> "NDEF Capability Container (CC)"
                dynLockPage -> "Dynamic Lock Bytes (0..2) + RFUI"
                cfg0Page -> "MIRROR / RFUI / MIRROR_PAGE / AUTH0 (0x${auth0.toString(16).uppercase().padStart(2, '0')})"
                cfg1Page -> "ACCESS (0x${accessByte.toString(16).uppercase().padStart(2, '0')}) / RFUI"
                pwdPage -> "PWD (32-bit Password — Write-Only Register)"
                packPage -> "PACK (16-bit Password Acknowledge — Write-Only)"
                else -> "User Page $p"
            }

            pages += MemoryPage(
                index = p,
                byteOffset = p * 4,
                hexBytes = rawHex,
                asciiPreview = when {
                    p == pwdPage || p == packPage -> "[WRITE-ONLY]"
                    rawHex != null -> HexUtils.hexToAscii(rawHex)
                    else -> "[INACCESSIBLE]"
                },
                sectionType = section,
                readState = readState,
                writeState = writeState,
                annotation = annotation
            )
        }

        val lockSummary = buildString {
            append("Static Lock: 0x${staticLock0.toString(16).uppercase().padStart(2, '0')} 0x${staticLock1.toString(16).uppercase().padStart(2, '0')}")
            if (dynLockBytes != null && dynLockBytes.size >= 3) {
                append(" • Dynamic Lock: ${HexUtils.bytesToHex(dynLockBytes.copyOfRange(0, 3))}")
            }
            if (auth0 < totalPages) {
                append(" • AUTH0=Page $auth0")
            }
        }

        return MemoryLayout(
            pageSizeBytes = 4,
            totalPages = totalPages,
            totalCapacityBytes = totalPages * 4,
            accessibleBytes = accessibleBytes,
            inaccessiblePagesCount = inaccessibleCount,
            pages = pages,
            lockSummary = lockSummary,
            transparencyNotice = "Only pages confirmed via NFC READ responses are displayed. PWD/PACK registers and protected pages are never fabricated."
        )
    }

    private fun buildUltralightLayout(snapshot: RawTagSnapshot, family: ChipFamily): MemoryLayout {
        val totalPages = (family.totalCapacityBytes ?: 64) / 4
        var accessible = 0
        var inaccessible = 0
        val pages = (0 until totalPages).map { p ->
            val raw = snapshot.readablePages[p]
            if (raw != null) accessible += 4 else inaccessible++
            MemoryPage(
                index = p,
                byteOffset = p * 4,
                hexBytes = raw,
                asciiPreview = raw?.let { HexUtils.hexToAscii(it) } ?: "[INACCESSIBLE]",
                sectionType = when {
                    p <= 1 -> MemorySectionType.UID_MANUFACTURER
                    p == 2 -> MemorySectionType.LOCK_BYTES
                    p == 3 -> MemorySectionType.CAPABILITY_CONTAINER
                    else -> MemorySectionType.USER_MEMORY
                },
                readState = if (raw != null) MemoryAccessState.READABLE else MemoryAccessState.PROTECTED_UNREADABLE,
                writeState = if (p <= 1) MemoryAccessState.PERMANENTLY_LOCKED else if (raw != null) MemoryAccessState.WRITABLE else MemoryAccessState.UNKNOWN,
                annotation = if (p <= 3) "Header / Lock / OTP Page $p" else "User Page $p"
            )
        }
        return MemoryLayout(
            pageSizeBytes = 4,
            totalPages = totalPages,
            totalCapacityBytes = totalPages * 4,
            accessibleBytes = accessible,
            inaccessiblePagesCount = inaccessible,
            pages = pages,
            lockSummary = "Ultralight static lock & OTP pages inspected where readable.",
            transparencyNotice = "Inaccessible pages remain blank and are never assumed readable."
        )
    }

    private fun buildMifareClassicLayout(snapshot: RawTagSnapshot, family: ChipFamily): MemoryLayout {
        val blockCount = snapshot.mifareClassicBlockCount ?: if (family == ChipFamily.MIFARE_CLASSIC_4K) 256 else 64
        var accessible = 0
        var inaccessible = 0
        val pages = (0 until blockCount).map { block ->
            val raw = snapshot.readablePages[block]
            if (raw != null) accessible += 16 else inaccessible++
            val isTrailer = (block < 128 && (block + 1) % 4 == 0) || (block >= 128 && (block - 128 + 1) % 16 == 0)
            MemoryPage(
                index = block,
                byteOffset = block * 16,
                hexBytes = raw,
                asciiPreview = raw?.let { HexUtils.hexToAscii(it) } ?: "[AUTH REQUIRED]",
                sectionType = when {
                    block == 0 -> MemorySectionType.UID_MANUFACTURER
                    isTrailer -> MemorySectionType.SECTOR_TRAILER
                    else -> MemorySectionType.DATA_BLOCK
                },
                readState = if (raw != null) MemoryAccessState.READABLE else MemoryAccessState.PROTECTED_UNREADABLE,
                writeState = if (block == 0) MemoryAccessState.PERMANENTLY_LOCKED else MemoryAccessState.PASSWORD_PROTECTED,
                annotation = when {
                    block == 0 -> "Manufacturer Block (Sector 0)"
                    isTrailer -> "Sector Trailer (Key A / Access Bits / Key B — Auth Required)"
                    else -> "Sector ${if (block < 128) block / 4 else 32 + (block - 128) / 16} Data Block $block"
                }
            )
        }
        return MemoryLayout(
            pageSizeBytes = 16,
            totalPages = blockCount,
            totalCapacityBytes = blockCount * 16,
            accessibleBytes = accessible,
            inaccessiblePagesCount = inaccessible,
            pages = pages,
            lockSummary = "MIFARE Classic sectors require authorized Key A / Key B authentication per sector.",
            transparencyNotice = "Unauthorized key recovery is disabled. Unauthenticated blocks are strictly marked inaccessible."
        )
    }

    private fun buildIso15693Layout(snapshot: RawTagSnapshot): MemoryLayout {
        val blockSize = snapshot.iso15693BlockSize ?: 4
        val totalBlocks = snapshot.iso15693BlockCount ?: maxOf(snapshot.readablePages.keys.maxOrNull()?.plus(1) ?: 0, 28)
        var accessible = 0
        var inaccessible = 0
        val pages = (0 until totalBlocks).map { b ->
            val raw = snapshot.readablePages[b]
            if (raw != null) accessible += blockSize else inaccessible++
            MemoryPage(
                index = b,
                byteOffset = b * blockSize,
                hexBytes = raw,
                asciiPreview = raw?.let { HexUtils.hexToAscii(it) } ?: "[UNREADABLE]",
                sectionType = if (b == 0) MemorySectionType.CAPABILITY_CONTAINER else MemorySectionType.USER_MEMORY,
                readState = if (raw != null) MemoryAccessState.READABLE else MemoryAccessState.PROTECTED_UNREADABLE,
                writeState = if (raw != null) MemoryAccessState.WRITABLE else MemoryAccessState.UNKNOWN,
                annotation = if (b == 0) "ISO 15693 Capability Container Block 0" else "ISO 15693 User Block $b"
            )
        }
        return MemoryLayout(
            pageSizeBytes = blockSize,
            totalPages = totalBlocks,
            totalCapacityBytes = totalBlocks * blockSize,
            accessibleBytes = accessible,
            inaccessiblePagesCount = inaccessible,
            pages = pages,
            lockSummary = "ISO 15693 block lock status reported per block where supported.",
            transparencyNotice = "Only blocks returned by READ_SINGLE_BLOCK (0x20) are populated."
        )
    }

    private fun buildGenericLayout(snapshot: RawTagSnapshot, chip: ChipIdentification): MemoryLayout {
        val pages = mutableListOf<MemoryPage>()
        var accessible = 0
        if (snapshot.readablePages.isNotEmpty()) {
            snapshot.readablePages.toSortedMap().forEach { (idx, hex) ->
                val bytesLen = runCatching { HexUtils.hexToBytes(hex).size }.getOrDefault(0)
                accessible += bytesLen
                pages += MemoryPage(
                    index = idx,
                    byteOffset = idx * maxOf(bytesLen, 4),
                    hexBytes = hex,
                    asciiPreview = HexUtils.hexToAscii(hex),
                    sectionType = MemorySectionType.USER_MEMORY,
                    readState = MemoryAccessState.READABLE,
                    writeState = if (snapshot.ndefIsWritable == true) MemoryAccessState.WRITABLE else MemoryAccessState.UNKNOWN,
                    annotation = "Accessible Frame #$idx"
                )
            }
        } else if (!snapshot.ndefRawBytesHex.isNullOrBlank()) {
            val ndefBytes = runCatching { HexUtils.hexToBytes(snapshot.ndefRawBytesHex) }.getOrDefault(ByteArray(0))
            accessible = ndefBytes.size
            val chunkSize = 16
            var idx = 0
            while (idx * chunkSize < ndefBytes.size) {
                val start = idx * chunkSize
                val end = minOf(start + chunkSize, ndefBytes.size)
                val slice = ndefBytes.copyOfRange(start, end)
                pages += MemoryPage(
                    index = idx,
                    byteOffset = start,
                    hexBytes = HexUtils.bytesToHex(slice),
                    asciiPreview = HexUtils.bytesToAscii(slice),
                    sectionType = MemorySectionType.USER_MEMORY,
                    readState = MemoryAccessState.READABLE,
                    writeState = if (snapshot.ndefIsWritable == true) MemoryAccessState.WRITABLE else MemoryAccessState.READ_ONLY,
                    annotation = "NDEF File Chunk #$idx (Bytes $start..${end - 1})"
                )
                idx++
            }
        }

        return MemoryLayout(
            pageSizeBytes = if (pages.isNotEmpty()) 16 else 0,
            totalPages = pages.size,
            totalCapacityBytes = chip.totalCapacityBytes ?: snapshot.ndefMaxSizeBytes,
            accessibleBytes = accessible,
            inaccessiblePagesCount = snapshot.unreadablePages.size,
            pages = pages,
            lockSummary = "Application-level file memory (ISO-DEP / Smart Card); internal file directories require authorized application credentials.",
            transparencyNotice = "Only publicly readable NDEF or authorized file frames are shown. Protected smart-card applications are never probed without credentials."
        )
    }

    /**
     * Compares two authorized memory layouts page-by-page to inspect differences.
     */
    fun compareLayouts(baseline: MemoryLayout, compared: MemoryLayout): List<MemoryDiffEntry> {
        val baseMap = baseline.pages.associateBy { it.index }
        val compMap = compared.pages.associateBy { it.index }
        val allKeys = (baseMap.keys + compMap.keys).sorted()
        val diffs = mutableListOf<MemoryDiffEntry>()

        for (key in allKeys) {
            val b = baseMap[key]
            val c = compMap[key]
            val bHex = b?.hexBytes ?: "[INACCESSIBLE]"
            val cHex = c?.hexBytes ?: "[INACCESSIBLE]"
            if (bHex != cHex) {
                val summary = when {
                    b == null -> "Page present only in compared scan"
                    c == null -> "Page present only in baseline scan"
                    b.hexBytes == null && c.hexBytes != null -> "Became readable in compared scan"
                    b.hexBytes != null && c.hexBytes == null -> "Became inaccessible in compared scan"
                    else -> "Payload bytes changed"
                }
                diffs += MemoryDiffEntry(
                    pageIndex = key,
                    byteOffset = b?.byteOffset ?: c?.byteOffset ?: (key * 4),
                    baselineHex = bHex,
                    comparedHex = cHex,
                    sectionLabel = (b?.sectionType ?: c?.sectionType)?.label ?: "Memory",
                    changeSummary = summary
                )
            }
        }
        return diffs
    }
}
