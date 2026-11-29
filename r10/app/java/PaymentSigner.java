package example.r10;

import java.io.FileInputStream;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.net.ssl.SSLContext;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

public class PaymentSigner {
    private static final String LEGACY_DIGEST = "SHA-1";
    private static final String SIGNATURE_NAME = "SHA256withRSA";
    private static final int RSA_BITS = 2048;

    public byte[] etag(byte[] body) throws Exception {
        return MessageDigest.getInstance("MD5").digest(body);
    }

    public byte[] legacyFingerprint(byte[] body) throws Exception {
        return MessageDigest.getInstance(LEGACY_DIGEST).digest(body);
    }

    public byte[] contentId(byte[] body) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(body);
    }

    public byte[] strongId(byte[] body) throws Exception {
        return MessageDigest.getInstance("SHA3-256").digest(body);
    }

    public KeyPair newSigningKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_BITS);
        return generator.generateKeyPair();
    }

    public KeyPair newCurveKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator.generateKeyPair();
    }

    public KeyPair newEdwardsKey() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    public KeyPair newClassicExchangeKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    public KeyPair newDsaKey() throws Exception {
        return KeyPairGenerator.getInstance("DSA").generateKeyPair();
    }

    public KeyPair newPostQuantumKey() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
    }

    public KeyPair newPostQuantumKemKey() throws Exception {
        return KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
    }

    public byte[] sign(KeyPair pair, byte[] statement) throws Exception {
        Signature signature = Signature.getInstance(SIGNATURE_NAME);
        signature.initSign(pair.getPrivate());
        signature.update(statement);
        return signature.sign();
    }

    public byte[] signLegacy(KeyPair pair, byte[] statement) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(pair.getPrivate());
        signature.update(statement);
        return signature.sign();
    }

    public byte[] signCurve(KeyPair pair, byte[] statement) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(pair.getPrivate());
        signature.update(statement);
        return signature.sign();
    }

    public byte[] signPostQuantum(KeyPair pair, byte[] statement) throws Exception {
        Signature signature = Signature.getInstance("ML-DSA");
        signature.initSign(pair.getPrivate());
        signature.update(statement);
        return signature.sign();
    }

    public KeyAgreement agreeCurve() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }

    public KeyAgreement agreeModern() throws Exception {
        return KeyAgreement.getInstance("X25519");
    }

    public KeyAgreement agreeClassic() throws Exception {
        return KeyAgreement.getInstance("DiffieHellman");
    }

    public Cipher sealGcm() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public Cipher sealEcb() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public Cipher sealCbc() throws Exception {
        return Cipher.getInstance("AES/CBC/PKCS5Padding");
    }

    public Cipher sealSingle() throws Exception {
        return Cipher.getInstance("DES/CBC/PKCS5Padding");
    }

    public Cipher sealTriple() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }

    public Cipher sealStream() throws Exception {
        return Cipher.getInstance("RC4");
    }

    public Cipher wrapKey() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    public KeyGenerator aes128() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        return generator;
    }

    public KeyGenerator aes256() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator;
    }

    public Mac mac() throws Exception {
        return Mac.getInstance("HmacSHA256");
    }

    public Mac weakMac() throws Exception {
        return Mac.getInstance("HmacMD5");
    }

    public Object[] several() throws Exception {
        return new Object[] { MessageDigest.getInstance("MD5"), Cipher.getInstance("DES"), KeyFactory.getInstance("RSA") };
    }

    public SSLContext oldListener() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }

    public SSLContext modernListener() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    public KeyStore openStore() throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(new FileInputStream("r10/pki/store.p12"), "changeit".toCharArray());
        return store;
    }

    public KeyStore openLegacyStore() throws Exception {
        KeyStore store = KeyStore.getInstance("JKS");
        store.load(new FileInputStream("/etc/ledger/truststore.jks"), null);
        return store;
    }

    public String issueToken(KeyPair pair) {
        return Jwts.builder().setSubject("ledger").signWith(pair.getPrivate(), SignatureAlgorithm.RS256).compact();
    }

    public String issueSharedToken(javax.crypto.SecretKey key) {
        return Jwts.builder().setSubject("ledger").signWith(key, SignatureAlgorithm.HS256).compact();
    }
}
