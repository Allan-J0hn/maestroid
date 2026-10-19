package org.maestroidfixture.shared;

import android.content.Context;
import java.io.FileOutputStream;
import java.io.IOException;

// Planted: MST-FILE-001, a world-readable file mode (javac inlines the constant's value).
public final class LegacyFileStore {
    @SuppressWarnings("deprecation")
    public void writeLegacy(Context context) throws IOException {
        FileOutputStream output = context.openFileOutput("legacy.txt", Context.MODE_WORLD_READABLE);
        output.write(1);
        output.close();
    }
}
