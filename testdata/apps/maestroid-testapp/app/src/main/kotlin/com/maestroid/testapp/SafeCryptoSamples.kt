package com.maestroid.testapp

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher

// Negative controls for the crypto and randomness rules.
class SafeCryptoSamples {
    fun modernDigest(input: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(input)
    }

    fun modernCipher(): Cipher {
        return Cipher.getInstance("AES/GCM/NoPadding")
    }

    fun secureRandom(): Int {
        return SecureRandom().nextInt()
    }
}
