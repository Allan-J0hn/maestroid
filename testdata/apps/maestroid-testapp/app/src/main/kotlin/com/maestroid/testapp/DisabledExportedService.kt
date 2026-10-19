package com.maestroid.testapp

import android.app.Service
import android.content.Intent
import android.os.IBinder

// Fixture component: see the manifest for its planted exposure.
class DisabledExportedService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null
}
