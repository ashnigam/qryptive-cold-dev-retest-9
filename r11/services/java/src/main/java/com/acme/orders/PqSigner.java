package com.acme.orders;

import java.security.KeyPairGenerator;
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;

public class PqSigner {
    public java.security.KeyPair newKey() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastlePQCProvider());
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA", "BC");
        return g.generateKeyPair();
    }
}
