class ModernStorage {
    javax.crypto.Cipher cipher() throws java.lang.Exception {
        return javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
    }
    javax.crypto.Cipher block() throws java.lang.Exception {
        return com.google.crypto.tink.subtle.EngineFactory.CIPHER.getInstance("AES/ECB/NoPadding");
    }
    int nextId() {
        return new java.security.SecureRandom().nextInt();
    }
    void write(android.content.Context context) throws java.io.IOException {
        context.openFileOutput("cache.txt", 32768).close();
        context.getSharedPreferences("multidex.version", 4);
    }
}
