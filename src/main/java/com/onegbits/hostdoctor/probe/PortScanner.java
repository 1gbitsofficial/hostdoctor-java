package com.onegbits.hostdoctor.probe;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Parallel TCP connect checks: every port is dialed concurrently, so a scan
 * costs one timeout, not one per port.
 */
public final class PortScanner {

    public record ScanResult(String status, Double connectTimeMs, String error) {

        public static ScanResult open(double connectTimeMs) {
            return new ScanResult("open", Math.round(connectTimeMs * 10) / 10.0, null);
        }

        public static ScanResult timeout() {
            return new ScanResult("timeout", null, null);
        }

        public static ScanResult closed() {
            return new ScanResult("closed", null, null);
        }

        public static ScanResult error(String message) {
            return new ScanResult("error", null, message);
        }
    }

    /** Results are keyed by port in caller order (duplicates collapsed). */
    public Map<Integer, ScanResult> scan(String ip, List<Integer> ports, long connectTimeoutMs) {
        Set<Integer> unique = new LinkedHashSet<>(ports);

        InetAddress address;
        try {
            address = InetAddress.getByName(ip); // IP literal: no DNS lookup
        } catch (UnknownHostException e) {
            Map<Integer, ScanResult> results = new LinkedHashMap<>();
            for (int port : unique) {
                results.put(port, ScanResult.error("invalid IP address " + ip));
            }
            return results;
        }

        ExecutorService pool = Executors.newFixedThreadPool(Math.min(unique.size(), 32), runnable -> {
            Thread thread = new Thread(runnable, "hostdoctor-portscan");
            thread.setDaemon(true);
            return thread;
        });

        try {
            Map<Integer, Future<ScanResult>> futures = new LinkedHashMap<>();
            for (int port : unique) {
                futures.put(port, pool.submit(() -> connect(address, port, connectTimeoutMs)));
            }

            Map<Integer, ScanResult> results = new LinkedHashMap<>();
            for (Map.Entry<Integer, Future<ScanResult>> entry : futures.entrySet()) {
                results.put(entry.getKey(), await(entry.getValue(), connectTimeoutMs));
            }
            return results;
        } finally {
            pool.shutdownNow();
        }
    }

    private static ScanResult connect(InetAddress address, int port, long connectTimeoutMs) {
        long start = System.nanoTime();
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address, port), (int) connectTimeoutMs);
            return ScanResult.open((System.nanoTime() - start) / 1e6);
        } catch (SocketTimeoutException e) {
            return ScanResult.timeout();
        } catch (ConnectException e) {
            return ScanResult.closed();
        } catch (IOException e) {
            String message = e.getMessage();
            return ScanResult.error(message == null || message.isEmpty() ? e.getClass().getSimpleName() : message);
        }
    }

    private static ScanResult await(Future<ScanResult> future, long connectTimeoutMs) {
        try {
            return future.get(connectTimeoutMs + 2_000, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            return ScanResult.timeout();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return ScanResult.timeout();
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            String message = cause == null ? null : cause.getMessage();
            return ScanResult.error(message == null || message.isEmpty() ? "connection attempt failed" : message);
        }
    }
}
