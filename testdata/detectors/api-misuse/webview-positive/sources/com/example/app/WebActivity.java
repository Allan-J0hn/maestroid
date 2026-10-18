class WebActivity {
    void configure(android.webkit.WebView webView) {
        webView.getSettings().setJavaScriptEnabled(true);
        webView.addJavascriptInterface(new Object(), "bridge");
    }
}