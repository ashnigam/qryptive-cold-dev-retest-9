package harbor;
import java.security.*;
import javax.crypto.*;
class RelayCrypto {
    static final String HASH = "MD5";
    MessageDigest cached = MessageDigest.getInstance(HASH);
    RelayCrypto() throws Exception { }
    void ship() throws Exception {
        MessageDigest a = MessageDigest.getInstance("MD5"); MessageDigest b = MessageDigest.getInstance("SHA-1");
        Mac tag = Mac.getInstance("HmacSHA256");
        Cipher legacy = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher modern = Cipher.getInstance("AES/GCM/NoPadding");
        KeyAgreement finite = KeyAgreement.getInstance("DH");
        KeyAgreement curve = KeyAgreement.getInstance("ECDH");
        KeyAgreement mont = KeyAgreement.getInstance("X25519");
        Signature pq = Signature.getInstance("ML-DSA");
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
    }
}
