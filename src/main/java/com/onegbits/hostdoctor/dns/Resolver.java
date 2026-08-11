package com.onegbits.hostdoctor.dns;

import com.onegbits.hostdoctor.internal.Ip;

import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Resolves hostnames by querying DNS for A and AAAA records directly.
 *
 * <p>{@link InetAddress} is only the fallback: on a host without IPv6
 * connectivity the OS resolver hides AAAA records, which would make
 * HostDoctor report "no AAAA record" for a host that plainly has one. A
 * report must not state as fact something the probe did not establish.
 */
public class Resolver {

    private static final String DNS_FACTORY = "com.sun.jndi.dns.DnsContextFactory";

    private final int timeoutMs;
    private final int retries;

    public Resolver() {
        this(2000, 1);
    }

    public Resolver(int timeoutMs, int retries) {
        this.timeoutMs = timeoutMs;
        this.retries = retries;
    }

    /**
     * Resolves a hostname to its IPv4 and IPv6 addresses. IP literals are
     * returned as-is without a lookup. Override to supply addresses from
     * somewhere other than DNS.
     */
    public Resolved resolve(String host) {
        if (Ip.isIpv4(host)) {
            return new Resolved(List.of(host), List.of());
        }
        byte[] literal = Ip.parseIpv6(host);
        if (literal != null) {
            return new Resolved(List.of(), List.of(Ip.canonicalIpv6(literal)));
        }

        Resolved viaDns = queryDns(host);
        if (viaDns != null && !viaDns.isEmpty()) {
            return viaDns;
        }

        // DNS is unavailable or answered nothing; the OS resolver still sees
        // hosts-file entries and split-horizon setups.
        return queryOs(host);
    }

    /** Returns null when DNS could not be queried at all. */
    private Resolved queryDns(String host) {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, DNS_FACTORY);
        env.put("com.sun.jndi.dns.timeout.initial", String.valueOf(timeoutMs));
        env.put("com.sun.jndi.dns.timeout.retries", String.valueOf(retries));

        DirContext context = null;
        try {
            context = new InitialDirContext(env);
        } catch (NamingException | RuntimeException e) {
            return null;
        }

        try {
            // One query per record type: asking for both at once makes the
            // JNDI provider return nothing for some answers, and an empty
            // AAAA answer must never be mistaken for "no AAAA record".
            Set<String> ipv4 = new LinkedHashSet<>();
            Set<String> ipv6 = new LinkedHashSet<>();
            boolean gotA = lookup(context, host, "A", ipv4, false);
            boolean gotAaaa = lookup(context, host, "AAAA", ipv6, true);

            if (!gotA && !gotAaaa) {
                return null;
            }

            return new Resolved(new ArrayList<>(ipv4), new ArrayList<>(ipv6), gotAaaa);
        } finally {
            close(context);
        }
    }

    /** Returns whether the server actually answered this record-type query. */
    private static boolean lookup(DirContext context, String host, String type, Set<String> out, boolean ipv6) {
        try {
            Attributes attributes = context.getAttributes(host + ".", new String[] {type});
            collect(attributes.get(type), out, ipv6);
            return true;
        } catch (NameNotFoundException e) {
            return true; // NXDOMAIN is an answer: the record does not exist
        } catch (NamingException | RuntimeException e) {
            return false;
        }
    }

    private static Resolved queryOs(String host) {
        Set<String> ipv4 = new LinkedHashSet<>();
        Set<String> ipv6 = new LinkedHashSet<>();
        try {
            for (InetAddress address : InetAddress.getAllByName(host)) {
                if (address instanceof Inet4Address) {
                    ipv4.add(address.getHostAddress());
                } else if (address instanceof Inet6Address) {
                    ipv6.add(Ip.canonicalIpv6(address.getAddress()));
                }
            }
        } catch (UnknownHostException e) {
            return new Resolved(List.of(), List.of(), false);
        }

        return new Resolved(new ArrayList<>(ipv4), new ArrayList<>(ipv6), false);
    }

    private static void collect(Attribute attribute, Set<String> out, boolean ipv6) {
        if (attribute == null) {
            return;
        }
        try {
            NamingEnumeration<?> values = attribute.getAll();
            while (values.hasMore()) {
                String value = String.valueOf(values.next()).trim();
                if (ipv6) {
                    byte[] parsed = Ip.parseIpv6(value);
                    if (parsed != null) {
                        out.add(Ip.canonicalIpv6(parsed));
                    }
                } else if (Ip.isIpv4(value)) {
                    out.add(value);
                }
            }
        } catch (NamingException ignored) {
            // partial results are still usable
        }
    }

    private static void close(DirContext context) {
        if (context == null) {
            return;
        }
        try {
            context.close();
        } catch (NamingException ignored) {
        }
    }
}
