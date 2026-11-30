package com.acme.orders;

import io.jsonwebtoken.Jwts;
import java.security.PublicKey;

public class JwtVerifier {
    // partner tokens use RS256
    public Object verify(String token, PublicKey key) {
        return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
    }
}
