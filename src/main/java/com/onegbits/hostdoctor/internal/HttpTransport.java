package com.onegbits.hostdoctor.internal;

import com.onegbits.hostdoctor.Options;

/**
 * One HTTP request/response exchange. {@link RawHttpClient} is the real
 * implementation; the seam exists so redirect and policy handling can be
 * exercised without a live server.
 */
@FunctionalInterface
public interface HttpTransport {

    /**
     * @param pinIp connect to this already-vetted IP instead of resolving
     *              again (safe mode's rebinding protection); null resolves
     *              normally
     * @param forceUnverified skip TLS chain verification for this attempt
     */
    RawHttpClient.Result request(String url, Options options, String pinIp, boolean forceUnverified);
}
