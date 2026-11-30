package com.acme.shop;
import java.security.MessageDigest;
public class Etag {
    public static byte[] forBody(byte[] body) throws Exception {
        return MessageDigest.getInstance("MD5").digest(body);
    }
    public static byte[] strong(byte[] body) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(body);
    }
}
