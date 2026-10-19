package com.maestroid.testapp

import android.app.Activity
import android.os.Bundle
import android.widget.TextView

// Fixture component: see the manifest for its planted exposure. The body is free of rule, source and sink text.
class ExportedNoFilterActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val label = TextView(this)
        label.text = "exported without intent filter"
        setContentView(label)
    }
}
