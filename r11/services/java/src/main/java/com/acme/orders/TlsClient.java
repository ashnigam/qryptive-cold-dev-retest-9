package com.acme.orders;

import javax.net.ssl.SSLContext;

public class TlsClient {
    public SSLContext modern() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, null, null);
        return ctx;
    }

    public SSLContext legacyGateway() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1");
        ctx.init(null, null, null);
        return ctx;
    }
}
