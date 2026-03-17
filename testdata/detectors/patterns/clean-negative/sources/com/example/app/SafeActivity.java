class SafeActivity {
    void configure(android.webkit.WebView webView) {
        webView.getSettings().setLoadsImagesAutomatically(true);
    }
}