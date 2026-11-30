package com.acme.shop;
import javax.net.ssl.SSLContext;
public class TlsConfig {
    public SSLContext old() throws Exception { return SSLContext.getInstance("TLSv1"); }
    public SSLContext modern() throws Exception { return SSLContext.getInstance("TLSv1.3"); }
}
