package com.maestroid.testapp

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.widget.TextView

// Planted: an intent extra flows into a log call in the same method (MST-DATAFLOW-001 intent -> logs).
class ShareTargetActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sharedNote = intent.getStringExtra(Intent.EXTRA_TEXT)
        Log.d("MaestroidFixture", "shared note=" + sharedNote)
        val label = TextView(this)
        label.text = "share target"
        setContentView(label)
    }
}
