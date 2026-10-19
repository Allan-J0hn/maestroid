package com.maestroid.testapp

import android.util.Log

// Planted: MST-LOG-001, a sensitive keyword in a log message.
class TokenLogger {
    fun logSession(sessionToken: String) {
        Log.d("MaestroidFixture", "session token=" + sessionToken)
    }
}
