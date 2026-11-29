package example.r10;

import java.security.MessageDigest;
import java.security.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class SpringLedgerConfig {
    @Value("${ledger.signature.algorithm}")
    private String signatureAlgorithm;

    @Value("${ledger.digest.algorithm}")
    private String digestAlgorithm;

    @Value("${ledger.display.title}")
    private String title;

    public Signature signer() throws Exception {
        return Signature.getInstance(signatureAlgorithm);
    }

    public MessageDigest digester() throws Exception {
        return MessageDigest.getInstance(digestAlgorithm);
    }

    public String samlSignature() {
        return SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1;
    }

    public String samlSignatureModern() {
        return SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
    }
}
