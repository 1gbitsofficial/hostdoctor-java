package com.onegbits.hostdoctor.dns;

import java.util.ArrayList;
import java.util.List;

/**
 * Outcome of a DNS lookup: the IPv4 and IPv6 addresses of a host.
 *
 * @param ipv6Determined whether an AAAA answer was actually obtained. False
 *                       means the lookup fell back to the OS resolver, which
 *                       reports what this machine can reach rather than what
 *                       DNS holds - so an empty {@code ipv6} list is not
 *                       evidence that the host lacks AAAA records.
 */
public record Resolved(List<String> ipv4, List<String> ipv6, boolean ipv6Determined) {

    public Resolved {
        ipv4 = List.copyOf(ipv4);
        ipv6 = List.copyOf(ipv6);
    }

    public Resolved(List<String> ipv4, List<String> ipv6) {
        this(ipv4, ipv6, true);
    }

    public List<String> all() {
        List<String> out = new ArrayList<>(ipv4);
        out.addAll(ipv6);
        return out;
    }

    public boolean isEmpty() {
        return ipv4.isEmpty() && ipv6.isEmpty();
    }

    /** First IPv4 address, else first IPv6 address, else null. */
    public String first() {
        if (!ipv4.isEmpty()) {
            return ipv4.get(0);
        }
        if (!ipv6.isEmpty()) {
            return ipv6.get(0);
        }
        return null;
    }
}
