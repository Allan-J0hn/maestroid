package com.maestroid.testapp

import android.webkit.JavascriptInterface

// Object exposed to WebView JavaScript by DeepLinkWebActivity.
class FixtureJsBridge {
    @JavascriptInterface
    fun fixtureVersion(): String = "fixture-1"
}
