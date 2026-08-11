package com.onegbits.hostdoctor.cli;

import com.onegbits.hostdoctor.HostDoctor;
import com.onegbits.hostdoctor.Options;
import com.onegbits.hostdoctor.exception.HostDoctorException;
import com.onegbits.hostdoctor.report.HealthStatus;
import com.onegbits.hostdoctor.report.Report;

import java.io.PrintStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public final class Application {

    public static final int EXIT_HEALTHY = 0;
    public static final int EXIT_WARNING = 1;
    public static final int EXIT_CRITICAL = 2;
    public static final int EXIT_ERROR = 3;

    private static final List<String> COMMANDS =
        List.of("check", "http", "tls", "port", "ports", "network", "redirects", "security");

    private final PrintStream out;
    private final PrintStream err;

    public Application(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    public int run(String[] argv) {
        try {
            Parsed parsed = parse(argv);
            Map<String, String> flags = parsed.flags();

            if (flags.containsKey("version") || "version".equals(parsed.command())) {
                out.println("hostdoctor " + HostDoctor.VERSION);
                return EXIT_HEALTHY;
            }

            if (parsed.command() == null || parsed.command().equals("help") || flags.containsKey("help")) {
                out.print(usage());
                return parsed.command() == null && !flags.containsKey("help") ? EXIT_ERROR : EXIT_HEALTHY;
            }

            if (!COMMANDS.contains(parsed.command())) {
                err.println("Unknown command '" + parsed.command() + "'.");
                err.println();
                err.print(usage());
                return EXIT_ERROR;
            }

            HostDoctor doctor = new HostDoctor(buildOptions(flags));
            Report report = dispatch(doctor, parsed.command(), parsed.positional());

            if (flags.containsKey("json")) {
                out.println(report.toJson());
            } else {
                out.println(Renderer.render(report, flags.containsKey("ascii")));
            }

            return exitCode(report.status());
        } catch (HostDoctorException | IllegalArgumentException e) {
            err.println("hostdoctor: " + e.getMessage());
            return EXIT_ERROR;
        } catch (RuntimeException e) {
            err.println("hostdoctor: internal error: " + e);
            return EXIT_ERROR;
        }
    }

    private record Parsed(String command, List<String> positional, Map<String, String> flags) {
    }

    /** Flags map to their value, or "" when passed as a bare switch. */
    private static Parsed parse(String[] args) {
        String command = null;
        List<String> positional = new ArrayList<>();
        Map<String, String> flags = new LinkedHashMap<>();

        for (String arg : args) {
            if (arg.equals("-h")) {
                flags.put("help", "");
                continue;
            }
            if (arg.equals("-V")) {
                flags.put("version", "");
                continue;
            }
            if (arg.startsWith("--")) {
                String body = arg.substring(2);
                if (body.isEmpty()) {
                    continue;
                }
                int eq = body.indexOf('=');
                if (eq < 0) {
                    flags.put(body, "");
                } else {
                    flags.put(body.substring(0, eq), body.substring(eq + 1));
                }
                continue;
            }
            if (command == null) {
                command = arg.toLowerCase(Locale.ROOT);
            } else {
                positional.add(arg);
            }
        }

        return new Parsed(command, positional, flags);
    }

    private static Options buildOptions(Map<String, String> flags) {
        Options.Builder builder = Options.builder();

        for (Map.Entry<String, String> entry : flags.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            switch (name) {
                case "timeout" -> builder.timeout(durationFlag(name, value));
                case "connect-timeout" -> builder.connectTimeout(durationFlag(name, value));
                case "retries" -> builder.retries(intFlag(name, value));
                case "max-redirects" -> builder.maxRedirects(intFlag(name, value));
                case "expect" -> builder.expectedStatus(statusListFlag(value));
                case "no-safe-mode" -> builder.safeMode(false);
                case "insecure" -> builder.verifyTls(false);
                case "json", "ascii", "help", "version" -> {
                }
                default -> throw new IllegalArgumentException(
                    "Unknown flag '--" + name + "'. Run 'hostdoctor --help' for usage."
                );
            }
        }

        return builder.build();
    }

    private static Report dispatch(HostDoctor doctor, String command, List<String> args) {
        return switch (command) {
            case "check" -> doctor.check(requireArg(args, 0, "check <target>"));
            case "http" -> doctor.http(requireArg(args, 0, "http <url>"));
            case "tls" -> doctor.tls(
                requireArg(args, 0, "tls <host> [port]"),
                args.size() > 1 ? intArg(args.get(1), "port") : 443
            );
            case "port" -> doctor.port(
                requireArg(args, 0, "port <host> <port>"),
                intArg(requireArg(args, 1, "port <host> <port>"), "port")
            );
            case "ports" -> doctor.ports(
                requireArg(args, 0, "ports <host> <port,port,...>"),
                portListArg(requireArg(args, 1, "ports <host> <port,port,...>"))
            );
            case "network" -> doctor.network(requireArg(args, 0, "network <host>"));
            case "redirects" -> doctor.redirects(requireArg(args, 0, "redirects <url>"));
            case "security" -> doctor.security(requireArg(args, 0, "security <url>"));
            default -> throw new IllegalArgumentException("Unknown command '" + command + "'.");
        };
    }

    private static int exitCode(HealthStatus status) {
        return switch (status) {
            case HEALTHY -> EXIT_HEALTHY;
            case WARNING -> EXIT_WARNING;
            case DEGRADED, CRITICAL -> EXIT_CRITICAL;
        };
    }

    private static String requireArg(List<String> args, int index, String usage) {
        if (index >= args.size()) {
            throw new IllegalArgumentException("Missing argument. Usage: hostdoctor " + usage);
        }
        return args.get(index);
    }

    private static int intArg(String value, String name) {
        if (!isDigits(value)) {
            throw new IllegalArgumentException("Argument " + name + " must be a number, got '" + value + "'.");
        }
        return Integer.parseInt(value);
    }

    private static List<Integer> portListArg(String value) {
        List<Integer> ports = new ArrayList<>();
        for (String port : value.split(",")) {
            port = port.trim();
            if (port.isEmpty()) {
                continue;
            }
            ports.add(intArg(port, "port"));
        }
        if (ports.isEmpty()) {
            throw new IllegalArgumentException("At least one port is required.");
        }
        return ports;
    }

    private static Duration durationFlag(String name, String value) {
        double seconds;
        try {
            seconds = Double.parseDouble(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                "Flag --" + name + " requires a numeric value, e.g. --" + name + "=5."
            );
        }
        if (seconds <= 0) {
            throw new IllegalArgumentException("Flag --" + name + " must be greater than zero.");
        }
        return Duration.ofMillis(Math.round(seconds * 1000));
    }

    private static int intFlag(String name, String value) {
        if (!isDigits(value)) {
            throw new IllegalArgumentException(
                "Flag --" + name + " requires an integer value, e.g. --" + name + "=2."
            );
        }
        return Integer.parseInt(value);
    }

    private static int[] statusListFlag(String value) {
        List<Integer> statuses = new ArrayList<>();
        for (String status : value.split(",")) {
            status = status.trim();
            if (status.isEmpty()) {
                continue;
            }
            if (status.length() != 3 || !isDigits(status)) {
                throw new IllegalArgumentException("Invalid status code '" + status + "' in --expect.");
            }
            statuses.add(Integer.parseInt(status));
        }
        if (statuses.isEmpty()) {
            throw new IllegalArgumentException("Flag --expect requires at least one status code.");
        }

        int[] out = new int[statuses.size()];
        for (int i = 0; i < statuses.size(); i++) {
            out[i] = statuses.get(i);
        }
        return out;
    }

    private static boolean isDigits(String value) {
        if (value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static String usage() {
        return """
            HostDoctor - health checks for hosts, servers and web services.

            Usage:
              hostdoctor <command> [arguments] [flags]

            Commands:
              check <target>              Full health check (URL, host, IP or host:port)
              http <url>                  HTTP status, redirects and timing
              tls <host> [port]           TLS certificate validity and expiration
              port <host> <port>          Single TCP port connectivity
              ports <host> <p1,p2,...>    Scan several TCP ports in parallel
              network <host>              IPv4/IPv6 DNS resolution
              redirects <url>             Follow and report the redirect chain
              security <url>              Security response headers

            Flags:
              --json                      Machine-readable JSON report
              --timeout=<seconds>         Request timeout (default: 5)
              --connect-timeout=<seconds> TCP connect timeout (default: 5)
              --retries=<n>               Retries after a timeout (default: 0)
              --expect=<code[,code]>      Expected HTTP status code(s)
              --max-redirects=<n>         Redirect limit (default: 10)
              --no-safe-mode              Allow private/internal targets (SSRF guard off)
              --insecure                  Skip TLS verification for HTTP requests
              --ascii                     Plain ASCII output (no unicode symbols)
              -h, --help                  Show this help
              -V, --version               Show version

            Exit codes:
              0 healthy   1 warning   2 degraded/critical   3 error
            """;
    }
}
