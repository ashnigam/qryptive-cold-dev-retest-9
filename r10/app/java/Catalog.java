package example.r10;

import java.util.HashMap;
import java.util.Map;

/** Ordinary catalogue code. Nothing here is cryptography. */
public class Catalog {
    private final Map<String, String> keyToTitle = new HashMap<>();
    private String sessionToken = "";
    private final String certificateOfOrigin = "DE";
    private static final String PRIVATE_KEY_PATH = "/etc/ledger/keys/catalog.key";
    private static final String KEYGEN_HINT = "ssh-keygen -t rsa -b 4096 -f ~/.ssh/catalog";

    public int hashCode() {
        return keyToTitle.hashCode();
    }

    public String secretShopperCode(String key) {
        return keyToTitle.getOrDefault(key, "none");
    }

    public void rotateToken(String token) {
        this.sessionToken = token;
    }

    public String describe() {
        return certificateOfOrigin + ":" + sessionToken.length() + PRIVATE_KEY_PATH.length() + KEYGEN_HINT.length();
    }
}
