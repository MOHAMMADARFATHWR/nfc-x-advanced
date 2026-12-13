package com.example.nfcx.domain.engine

object HexUtils {
    private val HEX_CHARS = "0123456789ABCDEF".toCharArray()

    fun bytesToHex(bytes: ByteArray, separator: String = " "): String {
        if (bytes.isEmpty()) return ""
        val sb = StringBuilder(bytes.size * (2 + separator.length))
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
            if (separator.isNotEmpty() && i < bytes.lastIndex) {
                sb.append(separator)
            }
        }
        return sb.toString()
    }

    fun hexToBytes(hex: String): ByteArray {
        val cleaned = hex.replace(Regex("[^0-9A-Fa-f]"), "")
        require(cleaned.length % 2 == 0) { "Hex input must have an even number of nibbles." }
        val result = ByteArray(cleaned.length / 2)
        for (i in result.indices) {
            val hi = Character.digit(cleaned[i * 2], 16)
            val lo = Character.digit(cleaned[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character in input." }
            result[i] = ((hi shl 4) or lo).toByte()
        }
        return result
    }

    fun isValidHex(hex: String): Boolean {
        val cleaned = hex.replace(Regex("[\\s:-]"), "")
        return cleaned.isNotEmpty() && cleaned.length % 2 == 0 && cleaned.all {
            it in '0'..'9' || it in 'A'..'F' || it in 'a'..'f'
        }
    }

    fun bytesToAscii(bytes: ByteArray): String = buildString(bytes.size) {
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            append(if (v in 0x20..0x7E) v.toChar() else '.')
        }
    }

    fun hexToAscii(hex: String): String {
        return try {
            bytesToAscii(hexToBytes(hex))
        } catch (_: IllegalArgumentException) {
            "...."
        }
    }

    fun maskUid(uidHex: String): String {
        val tokens = uidHex.trim().split(Regex("[\\s:]+")).filter { it.isNotEmpty() }
        if (tokens.size <= 2) return "XX:XX"
        return tokens.mapIndexed { idx, token ->
            if (idx == 0 || idx == tokens.lastIndex) token else "XX"
        }.joinToString(":")
    }

    fun normalizeUidColon(bytes: ByteArray): String = bytesToHex(bytes, ":")
}
