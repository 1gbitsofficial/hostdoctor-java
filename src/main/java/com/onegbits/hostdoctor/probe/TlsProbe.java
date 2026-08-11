package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.Options;
import com.onegbits.hostdoctor.dns.Resolved;
import com.onegbits.hostdoctor.dns.Resolver;
import com.onegbits.hostdoctor.internal.HostnameMatcher;
import com.onegbits.hostdoctor.internal.Ip;
import com.onegbits.hostdoctor.internal.TlsContexts;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;
import com.onegbits.hostdoctor.target.TargetPolicy;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.Certificate;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class TlsProbe {

    private static final DateTimeFormatter ISO_UTC =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private final Resolver resolver;

    public TlsProbe(Resolver resolver) {
        this.resolver = resolver;
    }

    /**
     * @param resolved reuse of an earlier DNS lookup, or null to resolve here
     */
    public CheckResult run(String host, int port, Options options, TargetPolicy policy, Resolved resolved) {
        policy.assertHostAllowed(host);

        if (resolved == null) {
            resolved = resolver.resolve(host);
        }
        if (resolved.isEmpty()) {
            return unavailable(host, port, null, "dns_resolution_failed",
                "Could not resolve " + host + " to test TLS on port " + port + ".");
        }

        policy.assertIpsAllowed(host, resolved.all());
        String ip = resolved.first();

        Handshake handshake;
        try {
            handshake = handshake(host, ip, port, options);
        } catch (ConnectFailure e) {
            return unavailable(host, port, ip, "connect_failed",
                "TCP connection to " + host + ":" + port + " failed: " + e.getMessage() + ".");
        } catch (IOException e) {
            return unavailable(host, port, ip, "handshake_failed",
                "TLS handshake with " + host + ":" + port
                    + " failed; the service does not speak TLS or rejected the connection.");
        }

        X509Certificate cert = handshake.chain.length > 0 && handshake.chain[0] instanceof X509Certificate x509
            ? x509
            : null;
        if (cert == null) {
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("enabled", true);
            data.put("valid", false);
            data.put("host", host);
            data.put("port", port);
            data.put("ip", ip);
            data.put("protocol", handshake.protocol);
            return new CheckResult("tls", data, List.of(new Issue(
                IssueCode.TLS_INVALID,
                Severity.CRITICAL,
                "Could not parse the certificate presented by " + host + ":" + port + ".",
                "tls"
            )));
        }

        long now = System.currentTimeMillis() / 1000;
        long validFrom = cert.getNotBefore().getTime() / 1000;
        long validUntil = cert.getNotAfter().getTime() / 1000;
        int daysRemaining = (int) Math.floorDiv(validUntil - now, 86400);
        boolean expired = validUntil < now;
        boolean notYetValid = validFrom > now;

        List<String> sanDns = new ArrayList<>();
        List<String> sanIps = new ArrayList<>();
        parseSubjectAltNames(cert, sanDns, sanIps);
        String cn = rdnValue(cert.getSubjectX500Principal(), "CN");

        boolean hostnameMatch = HostnameMatcher.matches(host, sanDns, sanIps, cn);
        boolean selfSigned = cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal())
            && handshake.chain.length <= 1;
        boolean trusted = verifyChainTrust(host, ip, port, options);

        List<Issue> issues = new ArrayList<>();
        if (expired) {
            int expiredDays = Math.abs(daysRemaining);
            issues.add(new Issue(
                IssueCode.TLS_EXPIRED,
                Severity.CRITICAL,
                "TLS certificate for " + host + " expired "
                    + (expiredDays == 0 ? "today" : expiredDays + " day(s) ago") + ".",
                "tls",
                Map.of("valid_until", isoDate(validUntil))
            ));
        } else if (notYetValid) {
            issues.add(new Issue(
                IssueCode.TLS_INVALID,
                Severity.CRITICAL,
                "TLS certificate for " + host + " is not valid before " + isoDate(validFrom) + ".",
                "tls",
                Map.of("valid_from", isoDate(validFrom))
            ));
        } else if (daysRemaining <= options.tlsExpiryWarningDays()) {
            issues.add(new Issue(
                IssueCode.TLS_EXPIRING_SOON,
                Severity.WARNING,
                "TLS certificate for " + host + " expires in " + daysRemaining + " day(s).",
                "tls",
                Map.of("days_remaining", daysRemaining)
            ));
        }

        if (!hostnameMatch) {
            String covered = !sanDns.isEmpty()
                ? String.join(", ", sanDns.subList(0, Math.min(5, sanDns.size())))
                : (cn != null ? cn : "unknown");
            issues.add(new Issue(
                IssueCode.TLS_HOSTNAME_MISMATCH,
                Severity.CRITICAL,
                "TLS certificate does not match hostname " + host + " (certificate covers: " + covered + ").",
                "tls",
                Map.of("host", host)
            ));
        }

        if (!trusted && !expired && !notYetValid) {
            issues.add(new Issue(
                IssueCode.TLS_INVALID,
                Severity.CRITICAL,
                "TLS certificate chain for " + host + " is not trusted"
                    + (selfSigned ? " (self-signed certificate)" : "") + ".",
                "tls",
                Map.of("self_signed", selfSigned)
            ));
        }

        String issuer = rdnValue(cert.getIssuerX500Principal(), "O");
        if (issuer == null) {
            issuer = rdnValue(cert.getIssuerX500Principal(), "CN");
        }
        boolean valid = trusted && hostnameMatch && !expired && !notYetValid;

        Map<String, Object> certificate = new LinkedHashMap<>();
        certificate.put("subject", cn != null ? cn : (sanDns.isEmpty() ? null : sanDns.get(0)));
        certificate.put("issuer", issuer);
        certificate.put("self_signed", selfSigned);
        certificate.put("valid_from", isoDate(validFrom));
        certificate.put("valid_until", isoDate(validUntil));
        certificate.put("days_remaining", daysRemaining);
        certificate.put("san", sanDns);
        certificate.put("chain_length", handshake.chain.length);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("enabled", true);
        data.put("valid", valid);
        data.put("trusted", trusted);
        data.put("hostname_match", hostnameMatch);
        data.put("host", host);
        data.put("port", port);
        data.put("ip", ip);
        data.put("protocol", handshake.protocol);
        data.put("cipher", handshake.cipher);
        data.put("handshake_time_ms", handshake.handshakeMs);
        data.put("certificate", certificate);

        return new CheckResult("tls", data, issues);
    }

    private record Handshake(Certificate[] chain, String protocol, String cipher, double handshakeMs) {
    }

    private static final class ConnectFailure extends IOException {
        ConnectFailure(String message) {
            super(message);
        }
    }

    /** Inspecting handshake: accepts any certificate so it can be reported. */
    private Handshake handshake(String host, String ip, int port, Options options) throws IOException {
        Socket socket = connect(ip, port, options);
        try {
            SSLSocket ssl = (SSLSocket) TlsContexts.trustAllFactory().createSocket(socket, host, port, true);
            configure(ssl, host, options);

            long start = System.nanoTime();
            ssl.startHandshake();
            double handshakeMs = Math.round((System.nanoTime() - start) / 1e5) / 10.0;

            SSLSession session = ssl.getSession();
            Certificate[] chain;
            try {
                chain = session.getPeerCertificates();
            } catch (IOException | RuntimeException e) {
                chain = new Certificate[0];
            }
            String protocol = session.getProtocol();
            String cipher = session.getCipherSuite();
            ssl.close();

            return new Handshake(chain, protocol, cipher, handshakeMs);
        } catch (IOException e) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    /** Verifying handshake: chain trust only, hostname is judged separately. */
    private boolean verifyChainTrust(String host, String ip, int port, Options options) {
        try {
            Socket socket = connect(ip, port, options);
            try (SSLSocket ssl = (SSLSocket) TlsContexts.verifyingFactory(options.caFile())
                .createSocket(socket, host, port, true)) {
                configure(ssl, host, options);
                ssl.startHandshake();
                return true;
            }
        } catch (IOException e) {
            return false;
        }
    }

    private static Socket connect(String ip, int port, Options options) throws ConnectFailure {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(InetAddress.getByName(ip), port), (int) options.connectTimeoutMillis());
            socket.setSoTimeout((int) Math.max(1000, options.timeoutMillis()));
            return socket;
        } catch (IOException e) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            String message = e.getMessage();
            throw new ConnectFailure(message == null || message.isEmpty() ? "connection failed" : message);
        }
    }

    private static void configure(SSLSocket ssl, String host, Options options) throws IOException {
        SSLParameters parameters = ssl.getSSLParameters();
        if (!Ip.isIp(host)) {
            parameters.setServerNames(List.of(new SNIHostName(host)));
        }
        ssl.setSSLParameters(parameters);
        ssl.setSoTimeout((int) Math.max(1000, options.timeoutMillis()));
    }

    private CheckResult unavailable(String host, int port, String ip, String reason, String message) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("enabled", false);
        data.put("valid", false);
        data.put("host", host);
        data.put("port", port);
        data.put("ip", ip);
        return new CheckResult("tls", data, List.of(
            new Issue(IssueCode.TLS_UNAVAILABLE, Severity.CRITICAL, message, "tls", Map.of("reason", reason))
        ));
    }

    private static void parseSubjectAltNames(X509Certificate cert, List<String> dns, List<String> ips) {
        Collection<List<?>> sans;
        try {
            sans = cert.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            return;
        }
        if (sans == null) {
            return;
        }
        for (List<?> san : sans) {
            if (san.size() < 2 || !(san.get(0) instanceof Integer type) || !(san.get(1) instanceof String value)) {
                continue;
            }
            if (type == 2) {
                dns.add(value);
            } else if (type == 7) {
                ips.add(value);
            }
        }
    }

    private static String rdnValue(X500Principal principal, String type) {
        try {
            LdapName name = new LdapName(principal.getName(X500Principal.RFC2253));
            for (Rdn rdn : name.getRdns()) {
                if (rdn.getType().equalsIgnoreCase(type)) {
                    Object value = rdn.getValue();
                    return value == null ? null : value.toString();
                }
            }
        } catch (InvalidNameException ignored) {
        }
        return null;
    }

    private static String isoDate(long epochSeconds) {
        return ISO_UTC.format(Instant.ofEpochSecond(epochSeconds));
    }
}
