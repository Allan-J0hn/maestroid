package com.maestroid.testapp

// Planted: MST-SECRET-001 on an obviously fake key. The second field is a negative control (value under 8 chars).
class FixtureConfig {
    private val apiKey = "MAESTROID-FAKE-KEY-0000"
    private val password = "short"

    fun describe(): String {
        return apiKey.length.toString() + password.length.toString()
    }
}
