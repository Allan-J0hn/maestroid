package com.maestroid.testapp

import android.util.Log

// Negative control for MST-LOG-001.
class SafeLogger {
    fun logCount(itemCount: Int) {
        Log.d("MaestroidFixture", "item count=" + itemCount)
    }
}
