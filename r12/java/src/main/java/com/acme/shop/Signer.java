package com.acme.shop;
import java.security.*;
public class Signer {
    public byte[] sign(PrivateKey k, byte[] d) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(k); s.update(d); return s.sign();
    }
    public byte[] signSha1(PrivateKey k, byte[] d) throws Exception {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initSign(k); s.update(d); return s.sign();
    }
}
