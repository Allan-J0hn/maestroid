package org.maestroidfixture.shared;

import android.content.Intent;
import android.util.Log;

// Ownership probe: an intent extra flows into a log call in first-party code outside the application ID.
public final class SharedIntentLogger {
    public static void logReferrer(Intent intent) {
        String referrer = intent.getStringExtra("maestroid_referrer");
        Log.d("MaestroidFixture", "shared referrer=" + referrer);
    }
}
