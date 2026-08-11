package com.onegbits.hostdoctor.internal;

import com.onegbits.hostdoctor.exception.HostDoctorException;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;

public final class TlsContexts {

    private static final TrustManager[] TRUST_ALL = {
        new X509TrustManager() {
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
    };

    private TlsContexts() {
    }

    /**
     * Accepts any certificate. Used to inspect what a server presents;
     * chain trust is judged separately by a verifying handshake.
     */
    public static SSLSocketFactory trustAllFactory() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, TRUST_ALL, null);
            return context.getSocketFactory();
        } catch (GeneralSecurityException e) {
            throw new HostDoctorException("Could not initialize TLS context: " + e.getMessage(), e);
        }
    }

    /** Verifies against the JVM trust store, or a PEM bundle when given. */
    public static SSLSocketFactory verifyingFactory(Path caFile) {
        if (caFile == null) {
            return (SSLSocketFactory) SSLSocketFactory.getDefault();
        }

        try (InputStream in = new BufferedInputStream(Files.newInputStream(caFile))) {
            CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> certificates = certificateFactory.generateCertificates(in);
            if (certificates.isEmpty()) {
                throw new HostDoctorException("CA file '" + caFile + "' contains no certificates.");
            }

            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            int i = 0;
            for (Certificate certificate : certificates) {
                keyStore.setCertificateEntry("ca" + i++, certificate);
            }

            TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagerFactory.init(keyStore);

            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trustManagerFactory.getTrustManagers(), null);
            return context.getSocketFactory();
        } catch (IOException | GeneralSecurityException e) {
            throw new HostDoctorException("Could not load CA file '" + caFile + "': " + e.getMessage(), e);
        }
    }
}
