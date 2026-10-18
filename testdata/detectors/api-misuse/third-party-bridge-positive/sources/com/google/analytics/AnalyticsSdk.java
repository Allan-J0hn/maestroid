class AnalyticsSdk {
    void hook(android.webkit.WebView webView, Object bridge) {
        webView.addJavascriptInterface(bridge, "bridge");
    }
}