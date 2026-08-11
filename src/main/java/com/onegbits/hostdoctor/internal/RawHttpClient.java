package com.onegbits.hostdoctor.internal;

import com.onegbits.hostdoctor.Options;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * One HTTP/1.1 exchange over a raw socket. HostDoctor speaks HTTP itself
 * instead of using java.net.http because safe mode must pin the connection
 * to the DNS answer it validated (rebinding protection), and because the
 * report wants DNS/connect/TLS/TTFB timing per request.
 */
public final class RawHttpClient implements HttpTransport {

    public sealed interface Result permits Response, RequestError {
    }

    public record Timing(Double dnsMs, Double connectMs, Double appconnectMs, Double ttfbMs, Double totalMs) {
    }

    /** Header values are strings or lists of strings; names are lowercase. */
    public record Response(
        int status,
        String protocol,
        Map<String, Object> headers,
        boolean bodyTruncated,
        long bodyBytes,
        boolean tlsVerified,
        Timing timing,
        String ip
    ) implements Result {

        public String header(String name) {
            Object value = headers.get(name.toLowerCase(Locale.ROOT));
            if (value instanceof List<?> list) {
                return list.isEmpty() ? null : String.valueOf(list.get(0));
            }
            return value == null ? null : String.valueOf(value);
        }

        public String location() {
            return header("location");
        }

        public boolean isRedirect() {
            return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
        }
    }

    public record RequestError(String reason, String message) implements Result {

        public boolean isTimeout() {
            return "timeout".equals(reason);
        }

        public boolean isTlsVerificationFailure() {
            return "tls_verification_failed".equals(reason);
        }
    }

    @Override
    public Result request(String url, Options options, String pinIp, boolean forceUnverified) {
        UrlParts parts = UrlParts.parse(url);
        if (parts == null) {
            return new RequestError("request_failed", "could not parse URL '" + url + "'");
        }

        boolean https = "https".equals(parts.scheme());
        int port = parts.effectivePort();
        long startNs = System.nanoTime();
        long deadlineNs = startNs + options.timeoutMillis() * 1_000_000;

        InetAddress address;
        try {
            address = pinIp != null ? InetAddress.getByName(pinIp) : resolvePreferringIpv4(parts.host());
        } catch (UnknownHostException e) {
            return new RequestError("dns_resolution_failed", "could not resolve host " + parts.host());
        }
        double dnsMs = elapsedMs(startNs);

        boolean verify = options.verifyTls() && !forceUnverified;
        Socket socket = new Socket();
        try {
            try {
                socket.connect(new InetSocketAddress(address, port), (int) options.connectTimeoutMillis());
            } catch (SocketTimeoutException e) {
                return new RequestError("timeout", "connection to " + parts.host() + ":" + port + " timed out");
            } catch (ConnectException | NoRouteToHostException e) {
                return new RequestError("connection_refused", messageOf(e, "connection refused"));
            }
            double connectMs = elapsedMs(startNs);

            Double appconnectMs = null;
            if (https) {
                SSLSocket ssl = (SSLSocket) (verify
                    ? TlsContexts.verifyingFactory(options.caFile())
                    : TlsContexts.trustAllFactory()
                ).createSocket(socket, parts.host(), port, true);
                SSLParameters parameters = ssl.getSSLParameters();
                if (verify) {
                    parameters.setEndpointIdentificationAlgorithm("HTTPS");
                }
                if (!Ip.isIp(parts.host())) {
                    parameters.setServerNames(List.of(new SNIHostName(parts.host())));
                }
                ssl.setSSLParameters(parameters);
                ssl.setSoTimeout(remainingMs(deadlineNs));
                try {
                    ssl.startHandshake();
                } catch (SSLHandshakeException e) {
                    return isVerificationFailure(e)
                        ? new RequestError("tls_verification_failed", messageOf(e, "TLS certificate verification failed"))
                        : new RequestError("tls_handshake_failed", messageOf(e, "TLS handshake failed"));
                }
                appconnectMs = elapsedMs(startNs);
                socket = ssl;
            }

            socket.setSoTimeout(remainingMs(deadlineNs));
            OutputStream out = socket.getOutputStream();
            out.write(buildRequest(parts, port, https, options));
            out.flush();

            InputStream in = new BufferedInputStream(socket.getInputStream());

            int first = in.read();
            if (first < 0) {
                return new RequestError("request_failed", "no HTTP status received");
            }
            double ttfbMs = elapsedMs(startNs);

            String statusLine = (char) first + readLine(in);
            String protocol;
            int status;
            Map<String, Object> headers;
            while (true) {
                int space = statusLine.indexOf(' ');
                if (space <= 0 || !statusLine.startsWith("HTTP/")) {
                    return new RequestError("request_failed", "no HTTP status received");
                }
                protocol = statusLine.substring(0, space);
                String rest = statusLine.substring(space + 1).trim();
                int end = rest.indexOf(' ');
                try {
                    status = Integer.parseInt(end > 0 ? rest.substring(0, end) : rest);
                } catch (NumberFormatException e) {
                    return new RequestError("request_failed", "no HTTP status received");
                }
                headers = readHeaders(in, deadlineNs, socket);

                // Interim responses (100 Continue etc.) precede the real one.
                if (status >= 100 && status < 200 && status != 101) {
                    statusLine = readLine(in);
                    continue;
                }
                break;
            }

            boolean truncated = false;
            long bodyBytes = 0;
            if (!"HEAD".equals(options.method()) && status != 204 && status != 304) {
                long contentLength = parseContentLength(headers);
                long cap = options.maxBodyBytes();
                byte[] buffer = new byte[8192];
                while (contentLength < 0 || bodyBytes < contentLength) {
                    socket.setSoTimeout(remainingMs(deadlineNs));
                    long wanted = contentLength < 0 ? buffer.length : Math.min(buffer.length, contentLength - bodyBytes);
                    int read = in.read(buffer, 0, (int) wanted);
                    if (read < 0) {
                        break;
                    }
                    bodyBytes += read;
                    if (cap > 0 && bodyBytes > cap) {
                        truncated = true;
                        break; // enough of the body has been seen
                    }
                }
            }

            double totalMs = elapsedMs(startNs);
            return new Response(
                status,
                protocol,
                headers,
                truncated,
                bodyBytes,
                verify,
                new Timing(
                    round1(dnsMs),
                    round1(connectMs),
                    appconnectMs != null ? round1(appconnectMs) : null,
                    round1(ttfbMs),
                    round1(totalMs)
                ),
                address.getHostAddress()
            );
        } catch (SocketTimeoutException e) {
            return new RequestError("timeout", "request to " + parts.host() + ":" + port + " timed out");
        } catch (SSLHandshakeException e) {
            return isVerificationFailure(e)
                ? new RequestError("tls_verification_failed", messageOf(e, "TLS certificate verification failed"))
                : new RequestError("tls_handshake_failed", messageOf(e, "TLS handshake failed"));
        } catch (IOException e) {
            return new RequestError("request_failed", messageOf(e, "request failed"));
        } finally {
            close(socket);
        }
    }

    private static byte[] buildRequest(UrlParts parts, int port, boolean https, Options options) {
        boolean defaultPort = https ? port == 443 : port == 80;
        String hostHeader = parts.hostForUrl() + (defaultPort ? "" : ":" + port);

        Map<String, String[]> headers = new LinkedHashMap<>();
        headers.put("host", new String[] {"Host", hostHeader});
        headers.put("user-agent", new String[] {"User-Agent", options.userAgent()});
        headers.put("accept", new String[] {"Accept", "*/*"});
        headers.put("accept-encoding", new String[] {"Accept-Encoding", "gzip, deflate"});
        headers.put("connection", new String[] {"Connection", "close"});
        for (Map.Entry<String, String> entry : options.headers().entrySet()) {
            headers.put(entry.getKey().toLowerCase(Locale.ROOT), new String[] {entry.getKey(), entry.getValue()});
        }

        StringBuilder request = new StringBuilder();
        request.append(options.method()).append(' ').append(parts.pathAndQuery()).append(" HTTP/1.1\r\n");
        for (String[] header : headers.values()) {
            request.append(header[0]).append(": ").append(header[1]).append("\r\n");
        }
        request.append("\r\n");
        return request.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static Map<String, Object> readHeaders(InputStream in, long deadlineNs, Socket socket) throws IOException {
        Map<String, Object> headers = new LinkedHashMap<>();
        while (true) {
            socket.setSoTimeout(remainingMs(deadlineNs));
            String line = readLine(in);
            if (line.isEmpty()) {
                return headers;
            }

            int split = line.indexOf(':');
            if (split <= 0) {
                continue;
            }
            String name = line.substring(0, split).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(split + 1).trim();
            if (name.isEmpty()) {
                continue;
            }

            Object existing = headers.get(name);
            if (existing == null) {
                headers.put(name, value);
            } else if (existing instanceof List<?> list) {
                List<String> values = new ArrayList<>(list.size() + 1);
                for (Object item : list) {
                    values.add(String.valueOf(item));
                }
                values.add(value);
                headers.put(name, values);
            } else {
                List<String> values = new ArrayList<>(2);
                values.add(String.valueOf(existing));
                values.add(value);
                headers.put(name, values);
            }
        }
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder(64);
        int b;
        while ((b = in.read()) >= 0) {
            if (b == '\n') {
                break;
            }
            if (b != '\r') {
                sb.append((char) b);
            }
        }
        return sb.toString();
    }

    private static long parseContentLength(Map<String, Object> headers) {
        Object value = headers.get("content-length");
        String first = value instanceof List<?> list
            ? (list.isEmpty() ? null : String.valueOf(list.get(0)))
            : (value == null ? null : String.valueOf(value));
        if (first == null) {
            return -1;
        }
        try {
            long length = Long.parseLong(first.trim());
            return length >= 0 ? length : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static InetAddress resolvePreferringIpv4(String host) throws UnknownHostException {
        InetAddress[] all = InetAddress.getAllByName(host);
        for (InetAddress address : all) {
            if (address instanceof java.net.Inet4Address) {
                return address;
            }
        }
        return all[0];
    }

    private static boolean isVerificationFailure(Throwable e) {
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof CertificateException || cause instanceof CertPathValidatorException) {
                return true;
            }
        }
        return false;
    }

    private static String messageOf(Exception e, String fallback) {
        String message = e.getMessage();
        return message == null || message.isEmpty() ? fallback : message;
    }

    private static int remainingMs(long deadlineNs) throws SocketTimeoutException {
        long remaining = (deadlineNs - System.nanoTime()) / 1_000_000;
        if (remaining <= 0) {
            throw new SocketTimeoutException("transfer deadline exceeded");
        }
        return (int) Math.min(remaining, Integer.MAX_VALUE);
    }

    private static double elapsedMs(long startNs) {
        return (System.nanoTime() - startNs) / 1e6;
    }

    private static Double round1(double value) {
        return Math.round(value * 10) / 10.0;
    }

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }
}
