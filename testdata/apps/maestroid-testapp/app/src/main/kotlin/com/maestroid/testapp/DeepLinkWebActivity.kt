package com.maestroid.testapp

import android.app.Activity
import android.os.Bundle
import android.webkit.WebView

// Planted: MST-WEBVIEW-001 and MST-WEBVIEW-002 in a browsable deep-link handler.
class DeepLinkWebActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val webView = WebView(this)
        webView.settings.javaScriptEnabled = true
        webView.addJavascriptInterface(FixtureJsBridge(), "maestroidFixtureBridge")
        setContentView(webView)
    }
}
