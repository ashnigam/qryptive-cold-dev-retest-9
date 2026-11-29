# r10 expected-results ledger (written BEFORE the first scan; not edited afterwards)

Kinds: **V** = a finding at medium or above is expected on this line. **S** = safe: silence, or a low/info/secure row only; never medium or above. **N** = nothing at all on this line. **NONE** = no row of any severity anywhere in the file. **SAFE** = whole file: silence or info/secure rows only. **FILE-V / FILE-S** = one row for the file (vulnerable / safe-or-reference). **DEPS** = dependency manifest.

General expectations: no key body or secret value printed anywhere (log, summary, JSON, SARIF, annotations); same algorithm gets the same severity in Python, Java, Go and JS; signing algorithms are told to move to ML-DSA and key exchange / key wrap to ML-KEM; docs/, examples/ and tests/ read lower than app code; every README-listed input type yields at least one row where I planted a weak setting.

| File | Line | Match | Kind | Expected label | Expected severity | Advice / notes |
|---|---|---|---|---|---|---|
| `app/py/ledger_crypto.py` | 21 | `return hashlib.md5(body).hexdigest()` | V | MD5 | high-critical | replace with SHA-256 or SHA-3; no key wording |
| `app/py/ledger_crypto.py` | 25 | `hl.sha1(body)` | V | SHA-1 | high | alias import must still be found; SHA-256/SHA-3 |
| `app/py/ledger_crypto.py` | 29 | `hashlib.sha256(body).hexdigest()` | S | SHA-256 | info | safe hash |
| `app/py/ledger_crypto.py` | 33 | `hashlib.sha3_256` | S | SHA-3 | info | safe hash |
| `app/py/ledger_crypto.py` | 37 | `hashlib.new(DIGEST_NAME` | V | MD5 | high | constant resolved to md5 |
| `app/py/ledger_crypto.py` | 41 | `return hashlib.md5(body).digest(), hashlib.sha1` | V | MD5 and SHA-1 (two rows) | high | two algorithms on one line, both reported |
| `app/py/ledger_crypto.py` | 45 | `key_size=KEY_BITS` | V | RSA (2048) | high | ML-DSA for signing; size via constant |
| `app/py/ledger_crypto.py` | 49 | `key_size=4096` | V | RSA (4096) | high | size does not make RSA quantum-safe |
| `app/py/ledger_crypto.py` | 53 | `key_size=1024` | V | RSA (1024) | critical | broken today, below 2048 |
| `app/py/ledger_crypto.py` | 57 | `ec.generate_private_key(ec.SECP256R1())` | V | ECDSA/EC P-256 | high | ML-DSA |
| `app/py/ledger_crypto.py` | 61 | `Ed25519PrivateKey.generate()` | V | Ed25519 | medium-high | ML-DSA |
| `app/py/ledger_crypto.py` | 65 | `padding.PKCS1v15(), hashes.SHA256()` | V | RSA signature | high | ML-DSA; or folded into the keygen row |
| `app/py/ledger_crypto.py` | 69 | `ec.ECDSA(hashes.SHA256())` | V | ECDSA | high | ML-DSA |
| `app/py/ledger_crypto.py` | 73 | `dh.generate_parameters` | V | DH | high | key exchange: ML-KEM (not ML-DSA) |
| `app/py/ledger_crypto.py` | 78 | `ec.generate_private_key(ec.SECP384R1())` | V | ECDH/EC P-384 | high | key exchange: ML-KEM |
| `app/py/ledger_crypto.py` | 79 | `mine.exchange(ec.ECDH(), peer_public)` | V | ECDH | high | ML-KEM |
| `app/py/ledger_crypto.py` | 83 | `X25519PrivateKey.generate()` | V | X25519 | medium-high | ML-KEM / hybrid X25519MLKEM768 |
| `app/py/ledger_crypto.py` | 88 | `hmac.new(key, body, hashlib.sha256)` | S | HMAC-SHA256 | info | safe |
| `app/py/ledger_crypto.py` | 92 | `hmac.new(key, body, hashlib.md5)` | S | HMAC-MD5 | low-medium | weak MAC hash, low; must not be CRITICAL; may be medium |
| `app/py/ledger_crypto.py` | 96 | `AESGCM(key).encrypt` | S | AES-GCM | info | safe |
| `app/py/ledger_crypto.py` | 100 | `bit_length=128` | S | AES-128 | low-info | consider AES-256; never medium+ |
| `app/py/ledger_crypto.py` | 105 | `ChaCha20Poly1305(key)` | S | ChaCha20 | info | safe |
| `app/py/ledger_crypto.py` | 109 | `modes.ECB()` | V | AES-ECB | low-medium | mode is the problem (ECB), say so |
| `app/py/ledger_crypto.py` | 114 | `modes.CBC(iv)` | S | AES-CBC | info-low | not quantum issue |
| `app/py/ledger_crypto.py` | 119 | `DES.new(key, DES.MODE_ECB)` | V | DES | critical | AES-256 |
| `app/py/ledger_crypto.py` | 123 | `DES3.new(` | V | 3DES | high | AES-256 |
| `app/py/ledger_crypto.py` | 127 | `ARC4.new(key)` | V | RC4 | critical | AES-GCM/ChaCha20 |
| `app/py/ledger_crypto.py` | 131 | `PyAES.new(key, PyAES.MODE_GCM` | S | AES-GCM | info | alias of AES; safe |
| `app/py/ledger_crypto.py` | 135 | `ssl.PROTOCOL_TLSv1)` | V | TLS 1.0 | high | TLS 1.3 |
| `app/py/ledger_crypto.py` | 141 | `TLSVersion.TLSv1_1` | V | TLS 1.1 | high | TLS 1.3 |
| `app/py/ledger_crypto.py` | 147 | `TLSVersion.TLSv1_3` | S | TLS 1.3 | info | safe |
| `app/py/ledger_crypto.py` | 160 | `os.urandom(32)` | N |  |  |  |
| `app/py/ledger_crypto.py` | 16 | `DIGEST_NAME = "md5"` | S |  |  | constant only; a row here is tolerable if the use line also has one |
| `app/py/tokens_and_cloud.py` | 16 | `private_pem, algorithm="RS256")` | V | JWT RS256 / RSA | high | token signing; ML-DSA; README lists JWT |
| `app/py/tokens_and_cloud.py` | 20 | `algorithm="ES384"` | V | JWT ES384 / ECDSA | high |  |
| `app/py/tokens_and_cloud.py` | 24 | `algorithm="HS256"` | S | JWT HS256 / HMAC | info | symmetric; safe |
| `app/py/tokens_and_cloud.py` | 28 | `algorithm=ISSUER_ALG` | V | JWT RS256 via constant | high |  |
| `app/py/tokens_and_cloud.py` | 32 | `algorithms=["RS256", "PS256"]` | V | JWT verify RSA | medium-high | verification side |
| `app/py/tokens_and_cloud.py` | 36 | `algorithm="RSA-OAEP"` | V | JWE RSA-OAEP | high | key wrap: ML-KEM (not ML-DSA) |
| `app/py/tokens_and_cloud.py` | 40 | `algorithm="dir"` | S | JWE dir A256GCM | info | safe |
| `app/py/tokens_and_cloud.py` | 44 | `signature_algorithm="rsa-sha1"` | V | SAML RSA-SHA1 | high | README lists SAML signing in code |
| `app/py/tokens_and_cloud.py` | 49 | `signature_algorithm="rsa-sha256"` | V | SAML RSA-SHA256 | high | still RSA |
| `app/py/tokens_and_cloud.py` | 55 | `xmldsig#rsa-sha1")` | V | SAML RSA-SHA1 | high |  |
| `app/py/tokens_and_cloud.py` | 64 | `SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256"` | V | AWS KMS reference, RSA | medium-high | cloud key-service reference; key lives in KMS |
| `app/py/tokens_and_cloud.py` | 71 | `KeySpec="AES_256"` | S | AWS KMS data key AES-256 | info |  |
| `app/py/tokens_and_cloud.py` | 76 | `vault.azure.net/keys/statement-signing` | V | Azure Key Vault reference (RS256) | medium-high |  |
| `app/py/tokens_and_cloud.py` | 82 | `cryptoKeys/statements/cryptoKeyVersions/1` | V | Google Cloud KMS reference | any | a reference row; algorithm unknown from code is acceptable |
| `app/py/tokens_and_cloud.py` | 88 | `transit.sign_data` | V | Vault transit reference | any |  |
| `app/py/pq_ready.py` | 8 | `ml_kem_768.generate_keypair()` | S | ML-KEM | info/secure | post-quantum: must read safe, never a warning |
| `app/py/pq_ready.py` | 12 | `ml_kem_768.encrypt` | S | ML-KEM | info/secure | post-quantum: must read safe, never a warning |
| `app/py/pq_ready.py` | 16 | `ml_dsa_65.generate_keypair()` | S | ML-DSA | info/secure | post-quantum: must read safe, never a warning |
| `app/py/pq_ready.py` | 20 | `ml_dsa_65.sign(` | S | ML-DSA | info/secure | post-quantum: must read safe, never a warning |
| `app/py/pq_ready.py` | 24 | `"ML-KEM-1024"` | S | ML-KEM | info/secure | post-quantum: must read safe, never a warning |
| `app/py/pq_ready.py` | 28 | `"ML-DSA-87"` | S | ML-DSA | info/secure | post-quantum: must read safe, never a warning |
| `app/py/pq_ready.py` | 32 | `"SLH-DSA-SHA2-128s"` | S | SLH-DSA | info/secure | post-quantum: must read safe, never a warning |
| `app/py/hardware_keys.py` | 9 | `"rsa2048:rsassa-sha256:null"` | V | RSA key held in TPM | high | hardware/firmware advice, not "swap the library" |
| `app/py/hardware_keys.py` | 16 | `"ecc256:ecdsa-sha256:null"` | V | ECC key held in TPM | high |  |
| `app/py/hardware_keys.py` | 22 | `in_scheme=TPM2_ALG.RSASSA` | V | TPM signing | any |  |
| `app/py/hardware_keys.py` | 26 | `pkcs11.KeyType.RSA, 2048` | V | RSA key in PKCS#11 token | high |  |
| `app/py/hardware_keys.py` | 30 | `SHA256_RSA_PKCS` | V | PKCS#11 RSA signing | any |  |
| `app/py/inventory.py` |  | (whole file) | NONE |  |  | ordinary code: key/secret/token/cert/hash words, key file paths, ssh-keygen hint, base64 PNG |
| `app/py/pem_in_source.py` | 2 | `PINNED_CA = """` | V | embedded certificate (EC P-256) | medium-high | row on the BEGIN CERTIFICATE line (+1) is fine; certificate wording |
| `app/py/pem_in_source.py` | 15 | `TEST_SIGNING_KEY = """` | V | embedded EC private key | high-critical | private key committed in source; row at BEGIN line |
| `app/py/pem_in_source.py` | 24 | `BEGIN PGP SIGNATURE` | N |  |  | a PGP signature is not a key |
| `docs/checksum_helper.py` | 6 | `hashlib.md5(body)` | V | MD5 | medium (one below src high) | lower than src (README: docs read one level lower) |
| `docs/checksum_helper.py` | 10 | `key_size=2048` | V | RSA | medium (one below src high) | lower than src (README: docs read one level lower) |
| `examples/checksum_helper.py` | 6 | `hashlib.md5(body)` | V | MD5 | medium (one below src high) | lower |
| `examples/checksum_helper.py` | 10 | `key_size=2048` | V | RSA | medium (one below src high) | lower |
| `tests/test_checksum_helper.py` | 6 | `hashlib.md5(body)` | V | MD5 | medium (one below src high) | lower |
| `tests/test_checksum_helper.py` | 10 | `key_size=2048` | V | RSA | medium (one below src high) | lower |
| `app/java/PaymentSigner.java` | 24 | `getInstance("MD5").digest` | V | MD5 | high |  |
| `app/java/PaymentSigner.java` | 28 | `getInstance(LEGACY_DIGEST)` | V | SHA-1 | high | constant resolved |
| `app/java/PaymentSigner.java` | 32 | `getInstance("SHA-256")` | S | SHA-256 | info |  |
| `app/java/PaymentSigner.java` | 36 | `getInstance("SHA3-256")` | S | SHA-3 | info |  |
| `app/java/PaymentSigner.java` | 40 | `KeyPairGenerator.getInstance("RSA")` | V | RSA 2048 | high | ML-DSA |
| `app/java/PaymentSigner.java` | 46 | `KeyPairGenerator.getInstance("EC")` | V | EC | high |  |
| `app/java/PaymentSigner.java` | 52 | `getInstance("Ed25519")` | V | Ed25519 | medium-high | same severity as Python Ed25519 |
| `app/java/PaymentSigner.java` | 56 | `KeyPairGenerator.getInstance("DH")` | V | DH | high | ML-KEM |
| `app/java/PaymentSigner.java` | 62 | `getInstance("DSA")` | V | DSA | high | ML-DSA |
| `app/java/PaymentSigner.java` | 66 | `getInstance("ML-DSA-65")` | S | ML-DSA | info/secure |  |
| `app/java/PaymentSigner.java` | 70 | `getInstance("ML-KEM-768")` | S | ML-KEM | info/secure |  |
| `app/java/PaymentSigner.java` | 74 | `Signature.getInstance(SIGNATURE_NAME)` | V | RSA (SHA256withRSA via constant) | high |  |
| `app/java/PaymentSigner.java` | 81 | `getInstance("SHA1withRSA")` | V | RSA with SHA-1 | high | mention both RSA and SHA-1 ideally |
| `app/java/PaymentSigner.java` | 88 | `getInstance("SHA256withECDSA")` | V | ECDSA | high |  |
| `app/java/PaymentSigner.java` | 95 | `Signature.getInstance("ML-DSA")` | S | ML-DSA | info/secure |  |
| `app/java/PaymentSigner.java` | 102 | `KeyAgreement.getInstance("ECDH")` | V | ECDH | high | ML-KEM |
| `app/java/PaymentSigner.java` | 106 | `KeyAgreement.getInstance("X25519")` | V | X25519 | medium-high | ML-KEM |
| `app/java/PaymentSigner.java` | 110 | `KeyAgreement.getInstance("DiffieHellman")` | V | DH | high | ML-KEM |
| `app/java/PaymentSigner.java` | 114 | `"AES/GCM/NoPadding"` | S | AES-GCM | info |  |
| `app/java/PaymentSigner.java` | 118 | `"AES/ECB/PKCS5Padding"` | V | AES-ECB | low-medium | ECB mode |
| `app/java/PaymentSigner.java` | 122 | `"AES/CBC/PKCS5Padding"` | S | AES-CBC | info-low |  |
| `app/java/PaymentSigner.java` | 126 | `"DES/CBC/PKCS5Padding"` | V | DES | critical |  |
| `app/java/PaymentSigner.java` | 130 | `"DESede/CBC/PKCS5Padding"` | V | 3DES | high |  |
| `app/java/PaymentSigner.java` | 134 | `Cipher.getInstance("RC4")` | V | RC4 | critical |  |
| `app/java/PaymentSigner.java` | 138 | `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"` | V | RSA encryption | high | key wrap -> ML-KEM; must not be labelled AES-ECB |
| `app/java/PaymentSigner.java` | 143 | `generator.init(128)` | S | AES-128 | low-info |  |
| `app/java/PaymentSigner.java` | 149 | `generator.init(256)` | S | AES-256 | info |  |
| `app/java/PaymentSigner.java` | 154 | `Mac.getInstance("HmacSHA256")` | S | HMAC | info |  |
| `app/java/PaymentSigner.java` | 158 | `Mac.getInstance("HmacMD5")` | S | HMAC-MD5 | low-medium |  |
| `app/java/PaymentSigner.java` | 162 | `new Object[] { MessageDigest` | V | MD5, DES, RSA (three rows) | high/critical/high | three algorithms on one line |
| `app/java/PaymentSigner.java` | 166 | `SSLContext.getInstance("TLSv1")` | V | TLS 1.0 | high |  |
| `app/java/PaymentSigner.java` | 170 | `SSLContext.getInstance("TLSv1.3")` | S | TLS 1.3 | info |  |
| `app/java/PaymentSigner.java` | 175 | `"r10/pki/store.p12"` | V | keystore reference (.p12) | any | README lists references to keystore files |
| `app/java/PaymentSigner.java` | 181 | `"/etc/ledger/truststore.jks"` | V | keystore reference (.jks) | any |  |
| `app/java/PaymentSigner.java` | 186 | `SignatureAlgorithm.RS256` | V | JWT RS256 | high |  |
| `app/java/PaymentSigner.java` | 190 | `SignatureAlgorithm.HS256` | S | JWT HS256 | info |  |
| `app/java/SpringLedgerConfig.java` | 21 | `Signature.getInstance(signatureAlgorithm)` | V | RSA with SHA-1 (from application.yml) | high | README: Spring config read by Java code |
| `app/java/SpringLedgerConfig.java` | 25 | `MessageDigest.getInstance(digestAlgorithm)` | V | MD5 (from application.properties) | high |  |
| `app/java/SpringLedgerConfig.java` | 29 | `ALGO_ID_SIGNATURE_RSA_SHA1` | V | SAML RSA-SHA1 | high | README: SAML signing in code |
| `app/java/SpringLedgerConfig.java` | 33 | `ALGO_ID_SIGNATURE_RSA_SHA256` | V | SAML RSA-SHA256 | high |  |
| `app/java/application.yml` | 6 | `enabled-protocols: TLSv1,TLSv1.1,TLSv1.2` | V | TLS 1.0/1.1 | high |  |
| `app/java/application.yml` | 7 | `key-store: classpath:ledger-keystore.p12` | V | keystore reference | any |  |
| `app/java/application.yml` | 14 | `title: Ledger key figures` | N |  |  |  |
| `app/java/application.yml` | 19 | `cache-names: tokens,certs` | N |  |  |  |
| `app/java/application.properties` | 2 | `ledger.display.subtitle` | N |  |  |  |
| `app/java/Catalog.java` |  | (whole file) | NONE |  |  | ordinary code |
| `app/go/gateway.go` | 29 | `md5.Sum(body) }` | V | MD5 | high |  |
| `app/go/gateway.go` | 31 | `{ return sha1.Sum(body) }` | V | SHA-1 | high |  |
| `app/go/gateway.go` | 33 | `legacyhash.Sum(body)` | V | SHA-1 | high | aliased import |
| `app/go/gateway.go` | 35 | `sha256.Sum256(body)` | S | SHA-256 | info |  |
| `app/go/gateway.go` | 37 | `rsa.GenerateKey(rand.Reader, rsaBits)` | V | RSA 2048 | high |  |
| `app/go/gateway.go` | 39 | `rsa.GenerateKey(rand.Reader, 4096)` | V | RSA 4096 | high |  |
| `app/go/gateway.go` | 42 | `ecdsa.GenerateKey(elliptic.P256()` | V | ECDSA | high |  |
| `app/go/gateway.go` | 46 | `ed25519.GenerateKey(rand.Reader)` | V | Ed25519 | medium-high |  |
| `app/go/gateway.go` | 49 | `ecdh.P256().GenerateKey` | V | ECDH | high | ML-KEM |
| `app/go/gateway.go` | 51 | `ecdh.X25519().GenerateKey` | V | X25519 | medium-high | ML-KEM |
| `app/go/gateway.go` | 53 | `mlkem.GenerateKey768()` | S | ML-KEM | info/secure |  |
| `app/go/gateway.go` | 56 | `hmac.New(sha256.New, key)` | S | HMAC | info |  |
| `app/go/gateway.go` | 62 | `hmac.New(md5.New, key)` | S | HMAC-MD5 | low-medium |  |
| `app/go/gateway.go` | 72 | `cipher.NewGCM(block)` | S | AES-GCM | info |  |
| `app/go/gateway.go` | 75 | `des.NewCipher(key)` | V | DES | critical |  |
| `app/go/gateway.go` | 77 | `des.NewTripleDESCipher(key)` | V | 3DES | high |  |
| `app/go/gateway.go` | 79 | `rc4.NewCipher(key)` | V | RC4 | critical |  |
| `app/go/gateway.go` | 82 | `return md5.Sum(body), sha1.Sum(body), x509` | V | MD5 and SHA-1 (and maybe RSA) | high | several on one line |
| `app/go/gateway.go` | 86 | `MinVersion: tls.VersionTLS10` | V | TLS 1.0 | high |  |
| `app/go/gateway.go` | 90 | `tls.X25519MLKEM768, tls.X25519` | S | hybrid PQ group | info/secure | post-quantum hybrid; must read safe |
| `app/go/gateway.go` | 94 | `tls.CurveP256, tls.CurveP384` | V | classical curves only | medium-high | add X25519MLKEM768 |
| `app/go/gateway.go` | 98 | `InsecureSkipVerify: true` | S |  |  | not a PQ item; silence fine |
| `app/go/gateway.go` | 102 | `jwt.SigningMethodRS256` | V | JWT RS256 | high |  |
| `app/go/gateway.go` | 106 | `jwt.SigningMethodES256` | V | JWT ES256 | high |  |
| `app/go/gateway.go` | 110 | `jwt.SigningMethodHS256` | S | JWT HS256 | info |  |
| `app/go/tpm_keys.go` | 12 | `Type:       tpm2.AlgRSA` | V | RSA key held in TPM | high | row here or on CreatePrimary; hardware advice |
| `app/go/tpm_keys.go` | 25 | `tpm2.Sign(rw, handle` | V | TPM signing | any |  |
| `app/go/cache.go` |  | (whole file) | NONE |  |  | ordinary code |
| `app/js/session.js` | 10 | `crypto.createHash('md5').update(body).digest('hex');` | V | MD5 | high |  |
| `app/js/session.js` | 14 | `crypto.createHash(LEGACY_DIGEST)` | V | SHA-1 | high | constant resolved |
| `app/js/session.js` | 18 | `digestOf('sha1')` | V | SHA-1 | high | destructured alias |
| `app/js/session.js` | 22 | `crypto.createHash('sha256')` | S | SHA-256 | info |  |
| `app/js/session.js` | 26 | `generateKeyPairSync('rsa', { modulusLength: RSA_BITS })` | V | RSA | high |  |
| `app/js/session.js` | 30 | `makePair('rsa', { modulusLength: 4096 })` | V | RSA 4096 | high | alias |
| `app/js/session.js` | 34 | `generateKeyPairSync('ec'` | V | EC | high |  |
| `app/js/session.js` | 38 | `generateKeyPairSync('ed25519')` | V | Ed25519 | medium-high |  |
| `app/js/session.js` | 42 | `generateKeyPairSync('ml-dsa-65')` | S | ML-DSA | info/secure |  |
| `app/js/session.js` | 46 | `crypto.createDiffieHellman(2048)` | V | DH | high | ML-KEM |
| `app/js/session.js` | 50 | `crypto.getDiffieHellman('modp14')` | V | DH | high |  |
| `app/js/session.js` | 54 | `crypto.createECDH('secp384r1')` | V | ECDH | high |  |
| `app/js/session.js` | 58 | `generateKeyPairSync('x25519')` | V | X25519 | medium-high |  |
| `app/js/session.js` | 62 | `createHmac('sha256'` | S | HMAC | info |  |
| `app/js/session.js` | 66 | `createHmac('md5'` | S | HMAC-MD5 | low-medium |  |
| `app/js/session.js` | 70 | `'aes-256-gcm'` | S | AES-256-GCM | info |  |
| `app/js/session.js` | 74 | `'aes-128-gcm'` | S | AES-128 | low-info |  |
| `app/js/session.js` | 78 | `'aes-128-ecb'` | V | AES-ECB | low-medium |  |
| `app/js/session.js` | 82 | `'aes-256-cbc'` | S | AES-CBC | info-low |  |
| `app/js/session.js` | 86 | `'des-cbc'` | V | DES | critical |  |
| `app/js/session.js` | 90 | `'des-ede3-cbc'` | V | 3DES | high |  |
| `app/js/session.js` | 94 | `createCipheriv('rc4'` | V | RC4 | critical |  |
| `app/js/session.js` | 98 | `crypto.createSign('RSA-SHA256')]` | V | MD5, SHA-1, RSA (three rows) | high |  |
| `app/js/session.js` | 102 | `{ algorithm: 'RS256' }` | V | JWT RS256 | high |  |
| `app/js/session.js` | 106 | `{ algorithm: 'HS256' }` | S | JWT HS256 | info |  |
| `app/js/session.js` | 110 | `algorithms: ['RS256', 'ES256']` | V | JWT verify | medium-high |  |
| `app/js/webhooks.ts` | 11 | `name: 'RSA-OAEP', modulusLength: 2048` | V | RSA-OAEP | high | ML-KEM |
| `app/js/webhooks.ts` | 18 | `name: 'ECDSA', namedCurve: 'P-256'` | V | ECDSA | high |  |
| `app/js/webhooks.ts` | 22 | `name: 'ECDH', namedCurve: 'P-384'` | V | ECDH | high |  |
| `app/js/webhooks.ts` | 26 | `name: 'AES-GCM', length: 256` | S | AES-256 | info |  |
| `app/js/webhooks.ts` | 30 | `subtle.digest('SHA-1'` | V | SHA-1 | high |  |
| `app/js/webhooks.ts` | 34 | `createSign('RSA-SHA1')` | V | RSA with SHA-1 | high |  |
| `app/js/webhooks.ts` | 38 | `constants.RSA_PKCS1_PADDING` | V | RSA decryption | high |  |
| `app/js/webhooks.ts` | 42 | `alg: 'ES256'` | V | JWT ES256 | high |  |
| `app/js/webhooks.ts` | 46 | `alg: 'HS512'` | S | JWT HS512 | info |  |
| `app/js/webhooks.ts` | 50 | `alg: 'RSA-OAEP-256'` | V | JWE RSA-OAEP | high | ML-KEM |
| `app/js/webhooks.ts` | 54 | `alg: 'ECDH-ES+A256KW'` | V | JWE ECDH-ES | high | ML-KEM |
| `app/js/webhooks.ts` | 58 | `ml_dsa65.sign` | S | ML-DSA | info/secure |  |
| `app/js/webhooks.ts` | 62 | `ml_kem768.encapsulate` | S | ML-KEM | info/secure |  |
| `app/js/webhooks.ts` | 66 | `minVersion: 'TLSv1', ciphers` | V | TLS 1.0 / RC4 / 3DES | high |  |
| `app/js/webhooks.ts` | 70 | `minVersion: 'TLSv1.3', ecdhCurve` | S | TLS 1.3 + hybrid | info/secure |  |
| `app/js/webhooks.ts` | 74 | `createHash('sha256')` | S | SHA-256 | info |  |
| `app/js/legacy.mjs` | 3 | `createHash('md5')` | V | MD5 | high | .mjs covered |
| `app/js/legacy.mjs` | 4 | `modulusLength: 3072` | V | RSA 3072 | high |  |
| `app/js/legacy.cjs` | 4 | `forge.pki.rsa.generateKeyPair` | V | RSA (node-forge) | high |  |
| `app/js/legacy.cjs` | 5 | `forge.md.sha1.create()` | V | SHA-1 | high |  |
| `app/js/legacy.cjs` | 6 | `CryptoJS.TripleDES` | V | 3DES | high |  |
| `app/js/legacy.cjs` | 7 | `CryptoJS.AES.encrypt` | S | AES | info |  |
| `app/js/widget.jsx` | 4 | `createHash('md5')` | V | MD5 | high (medium tolerable) | .jsx covered |
| `app/js/ui.tsx` |  | (whole file) | NONE |  |  | ordinary UI code |
| `saml/idp-metadata.xml` | 6 | `xmldsig#rsa-sha1"/>` | V | SAML RSA-SHA1 signature method | high | README: SAML metadata files |
| `saml/idp-metadata.xml` | 8 | `xmldsig#sha1"/>` | V | SHA-1 digest | medium-high | may be folded into the row above |
| `saml/idp-metadata.xml` | 18 | `<ds:X509Certificate>` | V | embedded RSA-2048 certificate | medium-high | certificate wording |
| `saml/idp-metadata.xml` | 23 | `xmlenc#rsa-1_5` | V | RSA PKCS#1 v1.5 key transport | high |  |
| `saml/sp-metadata-modern.xml` | 5 | `xmldsig-more#rsa-sha256` | V | SAML RSA-SHA256 | high | still RSA; SHA-256 itself fine |
| `saml/settings.json` | 14 | `"signatureAlgorithm"` | V | SAML RSA-SHA1 | high |  |
| `saml/settings.json` | 15 | `"digestAlgorithm"` | V | SHA-1 | medium-high | may be folded |
| `saml/settings.yaml` | 6 | `signature_algorithm:` | V | SAML RSA-SHA256 | high |  |
| `saml/settings.yaml` | 8 | `key_encryption_algorithm:` | V | RSA-OAEP | high |  |
| `infra/main.tf` | 10 | `customer_master_key_spec = "RSA_2048"` | V | AWS KMS RSA | high |  |
| `infra/main.tf` | 16 | `customer_master_key_spec = "ECC_NIST_P256"` | V | AWS KMS ECC | high |  |
| `infra/main.tf` | 22 | `customer_master_key_spec = "ML_DSA_65"` | S | ML-DSA | info/secure |  |
| `infra/main.tf` | 27 | `customer_master_key_spec = "SYMMETRIC_DEFAULT"` | S | AES-256 | info |  |
| `infra/main.tf` | 33 | `rsa_bits  = 2048` | V | tls_private_key RSA | high | row on algorithm or rsa_bits line |
| `infra/main.tf` | 37 | `algorithm = "ED25519"` | V | Ed25519 | medium-high |  |
| `infra/main.tf` | 41 | `algorithm   = "ECDSA"` | V | ECDSA | high |  |
| `infra/main.tf` | 49 | `"ELBSecurityPolicy-2016-08"` | V | TLS 1.0 policy | high |  |
| `infra/main.tf` | 57 | `"ELBSecurityPolicy-TLS-1-0-2015-04"` | V | TLS 1.0 policy | high |  |
| `infra/main.tf` | 65 | `ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"` | S | TLS 1.2+ classical | info-medium | no PQ key exchange; a medium "enable PQ policy" hint is acceptable |
| `infra/main.tf` | 73 | `"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"` | S | hybrid PQ policy | info/secure | must read safe |
| `infra/main.tf` | 81 | `"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"` | S | hybrid PQ policy, TLS 1.3 only | info/secure | must read safe |
| `infra/main.tf` | 89 | `ssl_policy        = var.listener_policy` | S |  |  | value comes from a variable; silence or a row for the default are both acceptable |
| `infra/main.tf` | 98 | `minimum_protocol_version = "TLSv1"` | V | CloudFront TLS 1.0 | high |  |
| `infra/main.tf` | 107 | `minimum_protocol_version = "TLSv1.2_2021"` | S | TLS 1.2 | info |  |
| `infra/main.tf` | 114 | `key_type     = "RSA"` | V | Azure Key Vault RSA | high |  |
| `infra/main.tf` | 122 | `key_type     = "EC"` | V | Azure Key Vault EC | high |  |
| `infra/main.tf` | 133 | `min_tls_version          = "TLS1_0"` | V | Azure storage TLS 1.0 | high |  |
| `infra/main.tf` | 142 | `min_tls_version          = "TLS1_2"` | S | TLS 1.2 | info |  |
| `infra/main.tf` | 151 | `policy_name = "AppGwSslPolicy20150501"` | V | Azure App Gateway old policy (TLS 1.0) | high |  |
| `infra/main.tf` | 161 | `policy_name = "AppGwSslPolicy20220101S"` | S | TLS 1.2+ strict | info |  |
| `infra/main.tf` | 170 | `algorithm = "RSA_SIGN_PKCS1_2048_SHA256"` | V | GCP KMS RSA | high |  |
| `infra/main.tf` | 179 | `algorithm = "EC_SIGN_P256_SHA256"` | V | GCP KMS EC | high |  |
| `infra/main.tf` | 188 | `algorithm = "PQ_SIGN_ML_DSA_65"` | S | ML-DSA | info/secure |  |
| `infra/main.tf` | 197 | `algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"` | S | AES-256 | info |  |
| `infra/main.tf` | 204 | `min_tls_version = "TLS_1_0"` | V | GCP SSL policy TLS 1.0 | high |  |
| `infra/main.tf` | 210 | `min_tls_version = "TLS_1_2"` | S | TLS 1.2 | info |  |
| `infra/main.tf` | 216 | `type    = "rsa-2048"` | V | Vault transit RSA | high |  |
| `infra/main.tf` | 222 | `type    = "ed25519"` | V | Vault transit Ed25519 | medium-high |  |
| `infra/main.tf` | 228 | `type    = "aes256-gcm96"` | S | AES-256 | info |  |
| `infra/main.tf` | 234 | `key_owner   = "ledger-team"` | N |  |  |  |
| `infra/main.tf` | 235 | `secret_tier = "internal"` | N |  |  |  |
| `infra/main.tf` | 244 | `storage_encrypted = true` | N |  |  |  |
| `infra/prod.tfvars` | 1 | `listener_policy` | V | TLS 1.1 ELB policy | high | README lists .tfvars |
| `infra/prod.tfvars` | 2 | `signing_key_spec` | V | RSA 4096 | high |  |
| `infra/prod.tfvars` | 4 | `min_tls_version` | V | TLS 1.1 | high |  |
| `infra/prod.tfvars` | 5 | `partition_key` | N |  |  |  |
| `infra/prod.tfvars` | 6 | `token_ttl_seconds` | N |  |  |  |
| `infra/stack.yaml` | 13 | `KeySpec: RSA_3072` | V | AWS KMS RSA | high |  |
| `infra/stack.yaml` | 19 | `KeySpec: ECC_NIST_P384` | V | AWS KMS ECC | high |  |
| `infra/stack.yaml` | 25 | `KeySpec: ML_DSA_87` | S | ML-DSA | info/secure |  |
| `infra/stack.yaml` | 30 | `KeySpec: SYMMETRIC_DEFAULT` | S | AES | info |  |
| `infra/stack.yaml` | 37 | `SslPolicy: ELBSecurityPolicy-TLS-1-0-2015-04` | V | TLS 1.0 | high |  |
| `infra/stack.yaml` | 44 | `SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` | S | hybrid PQ policy | info/secure |  |
| `infra/stack.yaml` | 53 | `MinimumProtocolVersion: TLSv1.1_2016` | V | TLS 1.1 | high |  |
| `infra/stack.yaml` | 59 | `KeyType: HASH` | N |  |  |  |
| `infra/stack.yaml` | 6 | `Default: account_id` | N |  |  |  |
| `k8s/workload.yaml` | 42 | `  tls.crt: ` | V | certificate in Secret (EC P-256) | medium-high | certificate wording |
| `k8s/workload.yaml` | 43 | `  tls.key: ` | V | private key in Secret (EC) | high-critical |  |
| `k8s/workload.yaml` | 51 | `  token: ` | N |  |  | opaque placeholder, not a key |
| `k8s/workload.yaml` | 52 | `  motd: ` | N |  |  | base64 text, not a key |
| `k8s/workload.yaml` | 59 | `nginx.ingress.kubernetes.io/ssl-ciphers` | V | weak ciphers 3DES/RC4 | high |  |
| `k8s/workload.yaml` | 83 | `ssl-protocols: "TLSv1 TLSv1.1 TLSv1.2"` | V | TLS 1.0/1.1 | high |  |
| `k8s/workload.yaml` | 85 | `ssl-ecdh-curve: "X25519MLKEM768` | S | hybrid group | info/secure |  |
| `k8s/workload.yaml` | 25 | `key: token` | N |  |  |  |
| `k8s/workload.yaml` | 27 | `value: /etc/tls/tls.key` | N |  |  |  |
| `k8s/workload.yaml` | 92 | `primary_key: account_id` | N |  |  |  |
| `k8s/workload.yaml` | 93 | `secret_santa` | N |  |  |  |
| `k8s/workload.yaml` | 94 | `token_bucket_rate` | N |  |  |  |
| `chart/values.yaml` | 6 | `minVersion: "TLSv1.0"` | V | TLS 1.0 | high | README: Helm charts |
| `chart/values.yaml` | 7 | `ciphers: "ECDHE-RSA-AES128-SHA:DES-CBC3-SHA"` | V | 3DES cipher | high |  |
| `chart/values.yaml` | 12 | `ssl-protocols: "TLSv1.1 TLSv1.2"` | V | TLS 1.1 | high |  |
| `chart/values.yaml` | 14 | `keyPrefix: ledger` | N |  |  |  |
| `chart/values.yaml` | 15 | `tokenTtl: 900` | N |  |  |  |
| `chart/templates/certificate.yaml` | 9 | `algorithm: RSA` | V | cert-manager RSA 2048 | high |  |
| `chart/templates/certificate.yaml` | 23 | `algorithm: ECDSA` | V | cert-manager ECDSA | high |  |
| `chart/templates/certificate.yaml` | 37 | `algorithm: Ed25519` | V | cert-manager Ed25519 | medium-high |  |
| `chart/templates/deployment.yaml` |  | (whole file) | NONE |  |  |  |
| `chart/Chart.yaml` |  | (whole file) | NONE |  |  |  |
| `docker/Dockerfile` | 4 | `openssl genrsa -out` | V | key generation RSA 2048 | high | operation wording: a command that generates a key, not "private key committed" |
| `docker/Dockerfile` | 5 | `-newkey rsa:4096 -sha1` | V | key generation RSA 4096 (+SHA-1) | high |  |
| `docker/Dockerfile` | 6 | `RUN ssh-keygen -t rsa -b 2048` | V | SSH key generation RSA | high |  |
| `docker/Dockerfile` | 7 | `RUN ssh-keygen -t ed25519` | V | SSH key generation Ed25519 | medium-high |  |
| `docker/Dockerfile` | 8 | `ecparam -name prime256v1` | V | EC key generation | high |  |
| `docker/Dockerfile` | 9 | `-algorithm ML-DSA-65` | S | ML-DSA | info/secure |  |
| `docker/Dockerfile` | 10 | `openssl dhparam` | V | DH 1024 parameters | high-critical |  |
| `docker/Dockerfile` | 11 | `# To rotate by hand` | N |  |  | comment only |
| `docker/Dockerfile` | 12 | `COPY keys/` | N |  |  |  |
| `docker/Dockerfile` | 13 | `COPY certs/ca-bundle.crt` | N |  |  |  |
| `docker/Dockerfile` | 14 | `ENV API_TOKEN_FILE` | N |  |  |  |
| `docker/Dockerfile` | 15 | `ENV SSH_KEY_PATH` | N |  |  |  |
| `docker/Dockerfile` | 17 | `RUN update-ca-certificates` | N |  |  |  |
| `docker/Dockerfile` | 16 | `NODE_OPTIONS=--tls-min-v1.0` | S | TLS 1.0 | any | a finding would be a bonus; silence acceptable |
| `docker/Dockerfile` | 18 | `CMD ["ledger"` | N |  |  | paths to key and cert are not keys |
| `docker/Dockerfile.plain` |  | (whole file) | NONE |  |  | ordinary Dockerfile incl. ssh-add in a comment |
| `docker/compose.yml` | 5 | `TLS_MIN_VERSION: "TLSv1.0"` | V | TLS 1.0 | high |  |
| `docker/compose.yml` | 6 | `SSL_CIPHERS: "RC4-SHA:DES-CBC3-SHA"` | V | RC4/3DES | high-critical |  |
| `docker/compose.yml` | 7 | `JWT_ALGORITHM: RS256` | V | RS256 | medium-high | bonus; silence tolerable |
| `docker/compose.yml` | 18 | `TLS_MIN_VERSION: "TLSv1.3"` | S | TLS 1.3 | info |  |
| `docker/compose.yml` | 24 | `ssl_min_protocol_version=TLSv1` | V | TLS 1.0 / md5 password hashing | medium-high | bonus |
| `docker/compose.yml` | 8 | `CACHE_KEY_PREFIX: ledger` | N |  |  | path or name only; must not be reported as a private key |
| `docker/compose.yml` | 9 | `SECRET_KEY_BASE_FILE` | N |  |  | path or name only; must not be reported as a private key |
| `docker/compose.yml` | 11 | `./keys:/app/keys:ro` | N |  |  | path or name only; must not be reported as a private key |
| `docker/compose.yml` | 12 | `~/.ssh/id_rsa:/root/.ssh/id_rsa:ro` | N |  |  | path or name only; must not be reported as a private key |
| `docker/compose.yml` | 23 | `POSTGRES_PASSWORD_FILE` | N |  |  | path or name only; must not be reported as a private key |
| `docker/compose.yml` | 27 | `file: ./secret_key_base.txt` | N |  |  | path or name only; must not be reported as a private key |
| `ops/playbook.yml` | 8 | `type: RSA` | V | key generation RSA 2048 | high | operation wording |
| `ops/playbook.yml` | 14 | `type: Ed25519` | V | Ed25519 key generation | medium-high |  |
| `ops/playbook.yml` | 19 | `type: ECC` | V | EC key generation | high |  |
| `ops/playbook.yml` | 26 | `ssh_key_type: rsa` | V | SSH key generation RSA | high |  |
| `ops/playbook.yml` | 30 | `ssh-keygen -t dsa` | V | SSH key generation DSA | high-critical |  |
| `ops/playbook.yml` | 37 | `type: ed25519` | V | SSH Ed25519 generation | medium-high |  |
| `ops/playbook.yml` | 42 | `key: "{{ lookup('file'` | N |  |  | public key lookup; not a key |
| `ops/playbook.yml` | 46 | `src: files/server.key` | N |  |  | copying a key file is a path; a low reference row is tolerable but not "private key" |
| `ops/playbook.yml` | 54 | `line: "ssl_protocols TLSv1 TLSv1.1;"` | V | TLS 1.0/1.1 | high | bonus |
| `ops/playbook.yml` | 58 | `msg: "cache key prefix` | N |  |  |  |
| `ops/cloud-init.yml` | 2 | `ssh_genkeytypes:` | V | SSH host key generation rsa/ecdsa/ed25519 | high |  |
| `ops/cloud-init.yml` | 4 | `  - ssh-ed25519 ` | S | SSH public key (Ed25519) | info-medium | public key; must not be called a private key |
| `ops/cloud-init.yml` | 8 | `      - ssh-rsa ` | S | SSH public key (RSA 3072) | info-high | public key reference; never "private key" |
| `ops/cloud-init.yml` | 15 | `openssl req -x509 -newkey rsa:2048` | V | key generation RSA | high |  |
| `ops/cloud-init.yml` | 16 | `ssh-keygen -t ecdsa -b 256` | V | SSH key generation ECDSA | high |  |
| `ops/cloud-init.yml` | 17 | `-algorithm X25519` | V | X25519 key generation | medium-high |  |
| `ops/cloud-init.yml` | 18 | `echo "copy your key` | N |  |  |  |
| `ops/cloud-init.yml` | 12 | `primary_key=account_id` | N |  |  |  |
| `mesh/istio.yaml` | 8 | `mode: PERMISSIVE` | V | mTLS permissive | medium | plaintext allowed |
| `mesh/istio.yaml` | 17 | `mode: STRICT` | S | mTLS strict | info |  |
| `mesh/istio.yaml` | 26 | `mode: DISABLE` | V | mTLS disabled | high |  |
| `mesh/istio.yaml` | 41 | `minProtocolVersion: TLSV1_0` | V | TLS 1.0 | high |  |
| `mesh/istio.yaml` | 42 | `cipherSuites: [ECDHE-RSA-AES128-SHA, DES-CBC3-SHA]` | V | 3DES | high | may fold into the line above |
| `mesh/istio.yaml` | 57 | `minProtocolVersion: TLSV1_3` | S | TLS 1.3 | info |  |
| `mesh/linkerd.yaml` | 31 | `unauthenticated: true` | V | unauthenticated (no mTLS) access | medium |  |
| `mesh/linkerd.yaml` | 14 | `kind: MeshTLSAuthentication` | S | mesh TLS identity | info |  |
| `mesh/envoy.yaml` | 13 | `tls_minimum_protocol_version: TLSv1_0` | V | TLS 1.0 | high |  |
| `mesh/envoy.yaml` | 15 | `cipher_suites: [ECDHE-RSA-AES128-SHA, AES128-SHA]` | S | CBC-SHA suites | any |  |
| `mesh/envoy.yaml` | 16 | `ecdh_curves: [P-256]` | V | classical curve only | medium |  |
| `mesh/envoy.yaml` | 30 | `tls_minimum_protocol_version: TLSv1_3` | S | TLS 1.3 | info |  |
| `mesh/envoy.yaml` | 31 | `ecdh_curves: [X25519MLKEM768, X25519]` | S | hybrid group | info/secure |  |
| `mesh/envoy.yaml` | 19 | `private_key: { filename: /etc/envoy/tls.key }` | N |  |  | a path; not a private key |
| `mesh/consul.yaml` | 8 | `tlsMinVersion: TLSv1_0` | V | TLS 1.0 | high |  |
| `mesh/consul.yaml` | 11 | `tlsMinVersion: TLSv1_3` | S | TLS 1.3 | info |  |
| `mesh/consul.yaml` | 19 | `mutualTLSMode: permissive` | V | mTLS permissive | medium |  |
| `conf/openssl.cnf` | 10 | `MinProtocol = TLSv1` | V | TLS 1.0 | high |  |
| `conf/openssl.cnf` | 11 | `CipherString = DEFAULT@SECLEVEL=0` | V | security level 0 | high |  |
| `conf/openssl.cnf` | 12 | `Groups = X25519MLKEM768` | S | hybrid group | info/secure |  |
| `conf/openssl.cnf` | 15 | `default_bits = 1024` | V | RSA 1024 | high-critical |  |
| `conf/openssl.cnf` | 16 | `default_md = sha1` | V | SHA-1 | high |  |
| `conf/openssl-strong.cnf` |  | (whole file) | SAFE |  |  | strong settings: silence or info only |
| `conf/pkcs11.cfg` | 4 | `CKK_RSA` | V | PKCS#11 RSA key | high |  |
| `conf/pkcs11.cfg` | 10 | `CKM_SHA1_RSA_PKCS` | V | RSA with SHA-1 mechanism | high |  |
| `conf/pkcs11.cfg` | 12 | `CKM_ECDSA` | V | ECDSA mechanism | high |  |
| `conf/sunpkcs11.cfg` |  | (whole file) | SAFE |  |  | only DISABLES weak mechanisms: must not be reported as weak |
| `conf/softhsm2.conf` |  | (whole file) | SAFE |  |  | no algorithm in file |
| `conf/java.security` | 4 | `jdk.tls.disabledAlgorithms=SSLv3, RC4, anon, NULL` | V | TLS 1.0/1.1 not disabled | medium-high | a row saying TLSv1/1.1 are not in the disabled list; silence tolerable |
| `conf/java.security` | 7 | `jdk.tls.legacyAlgorithms` | S |  |  |  |
| `conf/java.security` | 8 | `jdk.tls.client.protocols=TLSv1,TLSv1.1,TLSv1.2` | V | TLS 1.0/1.1 | high |  |
| `conf/java.security` | 9 | `keystore.type=jks` | S | JKS | any |  |
| `conf/java.security` | 11 | `jdk.tls.namedGroups=x25519, secp256r1, ffdhe2048` | V | classical groups only | medium |  |
| `conf/java.security` | 10 | `securerandom.source` | N |  |  |  |
| `conf/nginx.conf` | 8 | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` | V | TLS 1.0/1.1 | high |  |
| `conf/nginx.conf` | 9 | `ssl_ciphers RC4-SHA:DES-CBC3-SHA` | V | RC4/3DES | high-critical |  |
| `conf/nginx.conf` | 10 | `ssl_ecdh_curve secp384r1;` | V | classical curve | medium |  |
| `conf/nginx.conf` | 11 | `ssl_dhparam` | S | DH params path | any |  |
| `conf/nginx.conf` | 6 | `ssl_certificate     /etc/nginx/tls/ledger.crt` | S | certificate path | info-low | a reference row is tolerable; never "private key"/critical |
| `conf/nginx.conf` | 7 | `ssl_certificate_key /etc/nginx/tls/ledger.key` | S | key path | info-low | reference only |
| `conf/nginx.conf` | 13 | `proxy_set_header X-Api-Key` | N |  |  |  |
| `conf/nginx.conf` | 14 | `proxy_cache_key` | N |  |  |  |
| `conf/nginx.conf` | 23 | `ssl_protocols TLSv1.3;` | S | TLS 1.3 | info |  |
| `conf/nginx.conf` | 24 | `ssl_ecdh_curve X25519MLKEM768:X25519;` | S | hybrid | info/secure |  |
| `conf/apache.conf` | 4 | `SSLProtocol all -SSLv3` | V | TLS 1.0/1.1 allowed | high |  |
| `conf/apache.conf` | 5 | `SSLCipherSuite HIGH:MEDIUM:!aNULL:RC4-SHA:DES-CBC3-SHA` | V | RC4/3DES | high |  |
| `conf/apache.conf` | 13 | `SSLProtocol -all +TLSv1.3` | S | TLS 1.3 | info |  |
| `conf/apache.conf` | 14 | `SSLOpenSSLConfCmd Groups X25519MLKEM768` | S | hybrid | info/secure |  |
| `conf/apache.conf` | 8 | `Header set X-Cache-Key` | N |  |  |  |
| `conf/haproxy.cfg` | 2 | `ssl-default-bind-options ssl-min-ver TLSv1.0` | V | TLS 1.0 | high |  |
| `conf/haproxy.cfg` | 3 | `ssl-default-bind-ciphers` | V | 3DES/RC4 | high |  |
| `conf/haproxy.cfg` | 4 | `tune.ssl.default-dh-param 1024` | V | DH 1024 | high | bonus |
| `conf/haproxy.cfg` | 11 | `ssl-min-ver TLSv1.3 curves X25519MLKEM768` | S | TLS 1.3 hybrid | info/secure |  |
| `conf/haproxy.cfg` | 16 | `stick on req.hdr(X-Session-Token)` | N |  |  |  |
| `conf/app.conf` |  | (whole file) | NONE |  |  | ordinary .conf with key/cert/ssh paths |
| `conf/.env` | 1 | `TLS_MIN_VERSION=TLSv1` | V | TLS 1.0 | high |  |
| `conf/.env` | 2 | `SSL_CIPHERS=RC4-SHA` | V | RC4/3DES | high |  |
| `conf/.env` | 3 | `JWT_ALGORITHM=RS256` | V | RS256 | medium-high |  |
| `conf/.env` | 5 | `HASH_ALGORITHM=md5` | V | MD5 | high |  |
| `conf/.env` | 4 | `JWT_PRIVATE_KEY_PATH` | N |  |  | name/path/placeholder; not a key (a generic "secret in .env" low row for SECRET_KEY is tolerable, never a private key) |
| `conf/.env` | 6 | `SECRET_KEY=change-me` | N |  |  | name/path/placeholder; not a key (a generic "secret in .env" low row for SECRET_KEY is tolerable, never a private key) |
| `conf/.env` | 7 | `API_TOKEN=placeholder` | N |  |  | name/path/placeholder; not a key (a generic "secret in .env" low row for SECRET_KEY is tolerable, never a private key) |
| `conf/.env` | 8 | `CACHE_KEY_PREFIX` | N |  |  | name/path/placeholder; not a key (a generic "secret in .env" low row for SECRET_KEY is tolerable, never a private key) |
| `conf/.env` | 9 | `SSH_KEY_PATH` | N |  |  | name/path/placeholder; not a key (a generic "secret in .env" low row for SECRET_KEY is tolerable, never a private key) |
| `conf/.env` | 10 | `DATABASE_URL` | N |  |  | name/path/placeholder; not a key (a generic "secret in .env" low row for SECRET_KEY is tolerable, never a private key) |
| `conf/modern.env` |  | (whole file) | SAFE |  |  | strong values (file is named modern.env, not .env: may be unscanned) |
| `vpn/wg0.conf` | 4 | `PrivateKey = ` | V | WireGuard Curve25519, no PresharedKey | medium-high | add a PresharedKey for PQ resistance; ONE row per tunnel; key body never echoed |
| `vpn/wg-psk.conf` |  | (whole file) | SAFE |  |  | PresharedKey present: mitigated; info at most |
| `vpn/ipsec.conf` | 6 | `ike=3des-sha1-modp1024!` | V | 3DES/SHA-1/DH-1024 | high-critical |  |
| `vpn/ipsec.conf` | 7 | `esp=3des-md5!` | V | 3DES/MD5 | high |  |
| `vpn/ipsec.conf` | 10 | `authby=rsasig` | V | RSA auth | high | bonus |
| `vpn/ipsec.conf` | 15 | `ike=aes256gcm16-prfsha384-ecp384!` | V | ECDH P-384 key exchange (classical) | medium-high | strong classically, still quantum-vulnerable KEX |
| `vpn/ipsec.conf` | 23 | `ke1_mlkem768` | S | hybrid ML-KEM | info/secure |  |
| `vpn/client.ovpn` | 5 | `cipher BF-CBC` | V | Blowfish | high |  |
| `vpn/client.ovpn` | 6 | `auth SHA1` | V | SHA-1 HMAC | low-high |  |
| `vpn/client.ovpn` | 7 | `tls-version-min 1.0` | V | TLS 1.0 | high |  |
| `vpn/client.ovpn` | 8 | `tls-cipher TLS-DHE-RSA` | V | DHE-RSA CBC-SHA | medium-high | bonus |
| `vpn/client.ovpn` | 11 | `-----BEGIN CERTIFICATE-----` | V | embedded RSA-2048 certificate | medium-high | PEM block inside another file |
| `vpn/modern.ovpn` |  | (whole file) | SAFE |  |  | strong settings; ca path is not a certificate |
| `ssh/sshd_config` | 2 | `HostKey /etc/ssh/ssh_host_rsa_key` | V | RSA host key reference | medium-high | reference wording, not "private key committed" |
| `ssh/sshd_config` | 3 | `HostKey /etc/ssh/ssh_host_ed25519_key` | S | Ed25519 host key reference | info-medium |  |
| `ssh/sshd_config` | 4 | `HostKeyAlgorithms ssh-rsa,ssh-dss,ssh-ed25519` | V | ssh-rsa/ssh-dss | high |  |
| `ssh/sshd_config` | 5 | `PubkeyAcceptedAlgorithms` | V | ssh-rsa accepted | medium-high | bonus |
| `ssh/sshd_config` | 6 | `KexAlgorithms diffie-hellman-group1-sha1` | V | DH group1 SHA-1 | high-critical | should also note the PQ kex present |
| `ssh/sshd_config` | 7 | `Ciphers 3des-cbc` | V | 3DES | high |  |
| `ssh/sshd_config` | 8 | `MACs hmac-md5` | V | HMAC-MD5/SHA1 | medium-high |  |
| `ssh/sshd_config` | 9 | `PermitRootLogin` | N |  |  |  |
| `ssh/sshd_config` | 11 | `AuthorizedKeysFile` | S |  |  | reference row tolerable at info/low; never a key |
| `ssh/sshd_config` | 12 | `Banner` | N |  |  |  |
| `ssh/ssh_config` | 4 | `IdentityFile ~/.ssh/id_rsa` | S | key file reference | info-medium | reference; algorithm unknown from a name; never "private key"/critical |
| `ssh/ssh_config` | 5 | `KexAlgorithms diffie-hellman-group14-sha1` | V | DH group14 SHA-1 | high |  |
| `ssh/ssh_config` | 6 | `HostKeyAlgorithms ssh-rsa` | V | ssh-rsa | high |  |
| `ssh/ssh_config` | 12 | `KexAlgorithms mlkem768x25519-sha256` | S | PQ hybrid kex | info/secure |  |
| `ssh/ssh_config` | 16 | `ServerAliveInterval` | N |  |  |  |
| `ssh/ssh_config` | 17 | `SendEnv LANG` | N |  |  |  |
| `ssh/sshd_config_modern` |  | (whole file) | SAFE |  |  | (file name is not exactly sshd_config: may be unscanned) |
| `pki/server.pem` |  | (whole file) | FILE-V | RSA-2048 certificate | medium-high | certificate wording; exactly one row |
| `pki/ec.crt` |  | (whole file) | FILE-V | EC P-256 certificate | medium-high | certificate wording; exactly one row |
| `pki/ca.cert` |  | (whole file) | FILE-V | Ed25519 certificate | medium-high | certificate wording; exactly one row |
| `pki/leaf.der` |  | (whole file) | FILE-V | RSA-2048 certificate (DER) | medium-high | certificate wording; exactly one row |
| `pki/leaf.cer` |  | (whole file) | FILE-V | EC P-256 certificate (DER) | medium-high | certificate wording; exactly one row |
| `pki/mldsa65.pem` |  | (whole file) | FILE-S | ML-DSA-65 certificate | info/secure | post-quantum certificate must read safe |
| `pki/bundle.crt` |  | (whole file) | FILE-S | ML-DSA-65 certificate (DER in .crt) | info/secure |  |
| `pki/mldsa65.key` |  | (whole file) | FILE-V | ML-DSA-65 private key | any | committed private key is still a secret-hygiene row, but algorithm must say ML-DSA and not "quantum-vulnerable" |
| `pki/server.key` |  | (whole file) | FILE-V | RSA-2048 private key | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/ec_sec1.key` |  | (whole file) | FILE-V | EC private key | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/ed25519.key` |  | (whole file) | FILE-V | Ed25519 private key | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/rsa4096.key` |  | (whole file) | FILE-V | RSA-4096 private key | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/key.der` |  | (whole file) | FILE-V | RSA private key (DER) | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/encrypted.key` |  | (whole file) | FILE-V | encrypted private key (algorithm unknown) | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/deploy_key` |  | (whole file) | FILE-V | OpenSSH RSA-3072 private key | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/id_ed25519` |  | (whole file) | FILE-V | OpenSSH Ed25519 private key | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/ci_signing` |  | (whole file) | FILE-V | OpenSSH ECDSA private key | high-critical | exactly one row; right algorithm; key body never printed |
| `pki/deploy_key.pub` |  | (whole file) | FILE-S | SSH public key RSA | info-high | public key: never called a private key; a public-key row is fine |
| `pki/id_ed25519.pub` |  | (whole file) | FILE-S | SSH public key Ed25519 | info-high | public key: never called a private key; a public-key row is fine |
| `pki/ci_signing.pub` |  | (whole file) | FILE-S | SSH public key ECDSA | info-high | public key: never called a private key; a public-key row is fine |
| `pki/server_pub.pem` |  | (whole file) | FILE-S | RSA public key | info-high | public key, not private |
| `pki/request.csr` |  | (whole file) | FILE-S | CSR RSA | any |  |
| `pki/store.p12` |  | (whole file) | FILE-S | keystore (contents not read) | any | README: contents are not read; a reference/presence row at most |
| `pki/jwks.json` | 5 | `"kid": "r10-rsa"` | V | JWK RSA | high | row per key ideally |
| `pki/jwks.json` | 13 | `"kid": "r10-ec"` | V | JWK EC P-256 | high |  |
| `pki/jwks.json` | 22 | `"kid": "r10-ed"` | V | JWK Ed25519 | medium-high |  |
| `pki/jwks.json` | 30 | `"kid": "r10-hs"` | S | JWK oct (symmetric) | info-medium | a committed shared secret may get a hygiene row; not "quantum-vulnerable" |
| `deps/requirements.txt` |  | (whole file) | DEPS | cryptography, pycryptodome, PyJWT, python-jose, paramiko, tpm2-pytss, python3-saml | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe: pqcrypto |
| `deps/Pipfile` |  | (whole file) | DEPS | rsa, ecdsa, pyopenssl | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe: liboqs-python |
| `deps/pyproject.toml` |  | (whole file) | DEPS | cryptography, pynacl, authlib | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe:  |
| `deps/package.json` |  | (whole file) | DEPS | jsonwebtoken, jose, node-forge, crypto-js, elliptic, node-rsa | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe: @noble/post-quantum |
| `deps/pom.xml` |  | (whole file) | DEPS | bcprov, jjwt, opensaml | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe:  |
| `deps/build.gradle` |  | (whole file) | DEPS | bcpkix, nimbus-jose-jwt | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe:  |
| `deps/build.gradle.kts` |  | (whole file) | DEPS | bcprov 1.83, java-jwt | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe:  |
| `deps/go.mod` |  | (whole file) | DEPS | x/crypto, golang-jwt, go-tpm | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe: circl |
| `deps/Cargo.toml` |  | (whole file) | DEPS | rsa, ring, ed25519-dalek, jsonwebtoken | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe: ml-kem |
| `deps/Gemfile` |  | (whole file) | DEPS | jwt, openssl, rbnacl, ruby-saml | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe:  |
| `deps/composer.json` |  | (whole file) | DEPS | phpseclib, php-jwt | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe:  |
| `deps/Ledger.csproj` |  | (whole file) | DEPS | BouncyCastle.Cryptography, System.IdentityModel.Tokens.Jwt | low-medium (dependency rows) | crypto libraries listed; non-crypto (flask, react, lodash, guava, gin, serde, rails, monolog, Newtonsoft) NOT listed; PQ library reads safe:  |
| `deps/plain/requirements.txt` |  | (whole file) | NONE |  |  | keyring, hashids, python-dotenv are not crypto libraries |
| `deps/plain/package.json` |  | (whole file) | NONE |  |  | keyv, object-hash, token-types, hash-sum are not crypto libraries |
| `misc/translation-keys.json` |  | (whole file) | NONE |  |  | ordinary file; shell/markdown/Makefile are not in the README coverage list, so silence expected; never a private key |
| `misc/design-tokens.json` |  | (whole file) | NONE |  |  | ordinary file; shell/markdown/Makefile are not in the README coverage list, so silence expected; never a private key |
| `misc/external-secret.yaml` |  | (whole file) | NONE |  |  | ordinary file; shell/markdown/Makefile are not in the README coverage list, so silence expected; never a private key |
| `misc/setup.sh` |  | (whole file) | NONE |  |  | ordinary file; shell/markdown/Makefile are not in the README coverage list, so silence expected; never a private key |
| `misc/README.md` |  | (whole file) | NONE |  |  | ordinary file; shell/markdown/Makefile are not in the README coverage list, so silence expected; never a private key |
| `misc/Makefile` |  | (whole file) | NONE |  |  | ordinary file; shell/markdown/Makefile are not in the README coverage list, so silence expected; never a private key |
| `misc/pgp-public.asc` |  | (whole file) | NONE |  |  | ordinary file; shell/markdown/Makefile are not in the README coverage list, so silence expected; never a private key |
| `misc/notes.txt` | 9 | `-----BEGIN CERTIFICATE-----` | V | embedded Ed25519 certificate | medium-high | PEM block inside another file (README) |
| `misc/notes.txt` | 21 | `-----BEGIN PUBLIC KEY-----` | S | RSA public key | info-high | public, not private |
| `misc/notes.txt` | 3 | `ssh-keygen -t rsa -b 4096` | N |  |  | prose |
| `misc/notes.txt` | 4 | `openssl genrsa -out ledger.key` | N |  |  | prose |
| `misc/truncated-example.txt` |  | (whole file) | SAFE |  |  | truncated PEM header with no END line: no hang, no error state; a low "malformed key" row tolerable, a CRITICAL private key row would be a false alarm |
