class LegacyStorage {
    javax.crypto.Cipher cipher() throws java.lang.Exception {
        return javax.crypto.Cipher.getInstance("AES");
    }
    int nextId() {
        return new java.util.Random().nextInt();
    }
    void write(android.content.Context context) throws java.io.IOException {
        context.openFileOutput("legacy.txt", 1).close();
    }
}
