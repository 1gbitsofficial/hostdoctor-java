package com.onegbits.hostdoctor.internal;

/**
 * IP literal parsing without java.net.InetAddress, whose getByName() falls
 * back to a DNS lookup for anything that is not a literal. Target parsing and
 * the SSRF policy must never touch the network.
 */
public final class Ip {

    private Ip() {
    }

    public static boolean isIpv4(String s) {
        return parseIpv4(s) != null;
    }

    public static boolean isIpv6(String s) {
        return parseIpv6(s) != null;
    }

    public static boolean isIp(String s) {
        return isIpv4(s) || isIpv6(s);
    }

    /** Strict dotted-quad parser; leading zeros are rejected. Null when invalid. */
    public static byte[] parseIpv4(String s) {
        if (s == null || s.isEmpty()) {
            return null;
        }
        byte[] out = new byte[4];
        int start = 0;
        for (int part = 0; part < 4; part++) {
            int end = part == 3 ? s.length() : s.indexOf('.', start);
            if (end < 0 || end == start || end - start > 3) {
                return null;
            }
            int value = 0;
            for (int i = start; i < end; i++) {
                char c = s.charAt(i);
                if (c < '0' || c > '9') {
                    return null;
                }
                value = value * 10 + (c - '0');
            }
            if (value > 255 || (end - start > 1 && s.charAt(start) == '0')) {
                return null;
            }
            out[part] = (byte) value;
            start = end + 1;
        }
        return out;
    }

    /** RFC 4291 textual IPv6 parser (zone IDs rejected). Null when invalid. */
    public static byte[] parseIpv6(String s) {
        if (s == null || s.length() < 2 || s.indexOf('%') >= 0) {
            return null;
        }

        String left;
        String right;
        int dc = s.indexOf("::");
        if (dc >= 0) {
            if (s.indexOf("::", dc + 1) >= 0) {
                return null;
            }
            left = s.substring(0, dc);
            right = s.substring(dc + 2);
        } else {
            left = s;
            right = null;
        }

        int[] leftWords = parseWords(left, right == null);
        if (leftWords == null) {
            return null;
        }
        int[] rightWords = right == null ? new int[0] : parseWords(right, true);
        if (rightWords == null) {
            return null;
        }

        int total = leftWords.length + rightWords.length;
        if (dc >= 0 ? total > 7 : total != 8) {
            return null;
        }

        byte[] out = new byte[16];
        for (int i = 0; i < leftWords.length; i++) {
            out[i * 2] = (byte) (leftWords[i] >> 8);
            out[i * 2 + 1] = (byte) leftWords[i];
        }
        int offset = 16 - rightWords.length * 2;
        for (int i = 0; i < rightWords.length; i++) {
            out[offset + i * 2] = (byte) (rightWords[i] >> 8);
            out[offset + i * 2 + 1] = (byte) rightWords[i];
        }
        return out;
    }

    /**
     * Parses colon-separated 16-bit words; the last word may be an embedded
     * IPv4 address (two words) when {@code v4TailAllowed}. Null when invalid.
     */
    private static int[] parseWords(String part, boolean v4TailAllowed) {
        if (part.isEmpty()) {
            return new int[0];
        }
        String[] pieces = part.split(":", -1);
        int[] words = new int[pieces.length + 1];
        int count = 0;
        for (int i = 0; i < pieces.length; i++) {
            String piece = pieces[i];
            if (piece.isEmpty()) {
                return null;
            }
            if (i == pieces.length - 1 && v4TailAllowed && piece.indexOf('.') >= 0) {
                byte[] v4 = parseIpv4(piece);
                if (v4 == null) {
                    return null;
                }
                words[count++] = ((v4[0] & 0xff) << 8) | (v4[1] & 0xff);
                words[count++] = ((v4[2] & 0xff) << 8) | (v4[3] & 0xff);
                continue;
            }
            if (piece.length() > 4) {
                return null;
            }
            int value = 0;
            for (int j = 0; j < piece.length(); j++) {
                int digit = Character.digit(piece.charAt(j), 16);
                if (digit < 0) {
                    return null;
                }
                value = (value << 4) | digit;
            }
            words[count++] = value;
        }
        int[] out = new int[count];
        System.arraycopy(words, 0, out, 0, count);
        return out;
    }

    public static String formatIpv4(byte[] bytes) {
        return (bytes[0] & 0xff) + "." + (bytes[1] & 0xff) + "." + (bytes[2] & 0xff) + "." + (bytes[3] & 0xff);
    }

    /** RFC 5952 canonical form: lowercase hex, longest zero run compressed. */
    public static String canonicalIpv6(byte[] bytes) {
        int[] words = new int[8];
        for (int i = 0; i < 8; i++) {
            words[i] = ((bytes[i * 2] & 0xff) << 8) | (bytes[i * 2 + 1] & 0xff);
        }

        int bestStart = -1;
        int bestLength = 0;
        int runStart = -1;
        for (int i = 0; i <= 8; i++) {
            if (i < 8 && words[i] == 0) {
                if (runStart < 0) {
                    runStart = i;
                }
            } else if (runStart >= 0) {
                int length = i - runStart;
                if (length > bestLength) {
                    bestStart = runStart;
                    bestLength = length;
                }
                runStart = -1;
            }
        }
        if (bestLength < 2) {
            bestStart = -1;
        }

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLength - 1;
                continue;
            }
            if (!sb.isEmpty() && sb.charAt(sb.length() - 1) != ':') {
                sb.append(':');
            }
            sb.append(Integer.toHexString(words[i]));
        }
        return sb.toString();
    }
}
