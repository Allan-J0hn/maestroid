package org.maestroidfixture.shared;

import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

// Planted: MST-SSL-001, a trust manager that accepts every server certificate.
public final class TrustAllManager implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
    }
}
