package com.maestroid.testapp

import java.security.MessageDigest
import javax.crypto.Cipher

// Planted weak crypto and randomness. Each function holds one planted call.
class WeakCryptoSamples {
    fun legacyDigest(input: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("MD5")
        return digest.digest(input)
    }

    fun legacyCipher(): Cipher {
        return Cipher.getInstance("AES/ECB/PKCS5Padding")
    }

    // "AES" alone defaults to ECB on Android.
    fun implicitEcbCipher(): Cipher {
        return Cipher.getInstance("AES")
    }

    fun insecureRandom(): Int {
        return java.util.Random().nextInt()
    }
}
