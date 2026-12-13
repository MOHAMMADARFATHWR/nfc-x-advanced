package com.example.nfcx.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class EncryptedPayload(
    val ciphertextBase64: String,
    val ivBase64: String,
    val usedHardwareKeystore: Boolean
)

/**
 * Encrypts sensitive local scan reports using AES-256-GCM backed by Android Keystore.
 * Uses a fresh 96-bit IV for every encryption operation. Never logs keys or plaintext payloads.
 */
class KeystoreCryptoManager(
    private val keyAlias: String = "nfcx_advanced_history_aes_key"
) {
    private val transformation = "AES/GCM/NoPadding"
    private val gcmTagBits = 128

    @Volatile
    private var jvmTestFallbackKey: SecretKey? = null

    val isAndroidKeystoreAvailable: Boolean
        get() = runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            true
        }.getOrDefault(false)

    private fun getOrCreateKey(): Pair<SecretKey, Boolean> {
        val keystoreKey = runCatching {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val existing = keyStore.getKey(keyAlias, null) as? SecretKey
            if (existing != null) {
                existing
            } else {
                val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                val spec = KeyGenParameterSpec.Builder(
                    keyAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true)
                    .build()
                keyGenerator.init(spec)
                keyGenerator.generateKey()
            }
        }.getOrNull()

        if (keystoreKey != null) {
            return keystoreKey to true
        }

        // Local JVM unit-test fallback (only used when AndroidKeyStore provider is unavailable in JVM tests)
        val fallback = jvmTestFallbackKey ?: synchronized(this) {
            jvmTestFallbackKey ?: KeyGenerator.getInstance("AES").apply {
                init(256, SecureRandom())
            }.generateKey().also { jvmTestFallbackKey = it }
        }
        return fallback to false
    }

    fun encrypt(plaintext: String): EncryptedPayload {
        val (key, hardwareBacked) = getOrCreateKey()
        val cipher = Cipher.getInstance(transformation)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return EncryptedPayload(
            ciphertextBase64 = encodeBase64(ciphertext),
            ivBase64 = encodeBase64(iv),
            usedHardwareKeystore = hardwareBacked
        )
    }

    fun decrypt(ciphertextBase64: String, ivBase64: String): Result<String> = runCatching {
        val (key, _) = getOrCreateKey()
        val iv = decodeBase64(ivBase64)
        val ciphertext = decodeBase64(ciphertextBase64)
        val cipher = Cipher.getInstance(transformation)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(gcmTagBits, iv))
        String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }

    companion object {
        private const val B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        internal fun encodeBase64(data: ByteArray): String {
            val out = StringBuilder(((data.size + 2) / 3) * 4)
            var i = 0
            while (i < data.size) {
                val b0 = data[i].toInt() and 0xFF
                val hasB1 = i + 1 < data.size
                val hasB2 = i + 2 < data.size
                val b1 = if (hasB1) data[i + 1].toInt() and 0xFF else 0
                val b2 = if (hasB2) data[i + 2].toInt() and 0xFF else 0
                val triple = (b0 shl 16) or (b1 shl 8) or b2
                out.append(B64_ALPHABET[(triple ushr 18) and 0x3F])
                out.append(B64_ALPHABET[(triple ushr 12) and 0x3F])
                out.append(if (hasB1) B64_ALPHABET[(triple ushr 6) and 0x3F] else '=')
                out.append(if (hasB2) B64_ALPHABET[triple and 0x3F] else '=')
                i += 3
            }
            return out.toString()
        }

        internal fun decodeBase64(input: String): ByteArray {
            val clean = input.filter { !it.isWhitespace() }
            require(clean.length % 4 == 0) { "Invalid Base64 length." }
            val pad = when {
                clean.endsWith("==") -> 2
                clean.endsWith("=") -> 1
                else -> 0
            }
            val out = ByteArray((clean.length / 4) * 3 - pad)
            var outIdx = 0
            var i = 0
            while (i < clean.length) {
                val c0 = decodeChar(clean[i])
                val c1 = decodeChar(clean[i + 1])
                val c2 = if (clean[i + 2] == '=') 0 else decodeChar(clean[i + 2])
                val c3 = if (clean[i + 3] == '=') 0 else decodeChar(clean[i + 3])
                val triple = (c0 shl 18) or (c1 shl 12) or (c2 shl 6) or c3
                if (outIdx < out.size) out[outIdx++] = ((triple ushr 16) and 0xFF).toByte()
                if (outIdx < out.size) out[outIdx++] = ((triple ushr 8) and 0xFF).toByte()
                if (outIdx < out.size) out[outIdx++] = (triple and 0xFF).toByte()
                i += 4
            }
            return out
        }

        private fun decodeChar(c: Char): Int {
            val idx = B64_ALPHABET.indexOf(c)
            require(idx >= 0) { "Invalid Base64 character." }
            return idx
        }
    }
}
