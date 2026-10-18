class SafeWebActivity {
    void configure(android.webkit.WebView webView) {
        webView.getSettings().setAllowFileAccess(false);
    }
}