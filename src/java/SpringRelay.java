package harbor;
import org.springframework.beans.factory.annotation.Value;
import java.security.*;
class SpringRelay {
 @Value("${relay.digest}") String algorithm;
 MessageDigest make() throws Exception { return MessageDigest.getInstance(algorithm); }
}
