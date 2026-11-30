# r11 expected ledger (written BEFORE the first scan; frozen)

Bands: NONE = no finding expected; INFO; LOW; MED; HIGH; CRIT.
Rule of thumb I used: classically broken or weak (RSA-1024, MD5/SHA-1 for security, TLS<1.2, RC4/DES/3DES,
BF-CBC) = HIGH. Quantum-vulnerable but classically fine (RSA >= 2048, ECDSA/ECDH, Ed25519, RS256) = MED at most,
and a strong RSA-4096 must never rank above a weak RSA-1024 beside it. Lines that only NAME a key/cert path = NONE.
Public keys and certs = at most LOW/MED about the algorithm, never "rotate / revoke / remove from repo".
Committed PRIVATE keys = a secret-in-repo finding (HIGH) in addition to the algorithm band.

## Python  (services/py)
- app/__init__.py, config.py, models.py, routes.py, crypto_boring.py, tls_client.py, tests/test_hashing.py, pyproject.toml, Dockerfile: NONE (config.py only names cert/key paths; tls_client sets TLS1.2 minimum, correct)
- app/hashing.py: sha256/pbkdf2/hmac-sha256 NONE; md5 etag (line ~24) LOW (cache validator, not security); sha1 partner signature (line ~29) MED
- app/keys.py: rsa key_size=1024 (line 5) HIGH; key_size=4096 (line 9) LOW-MED quantum-only, strictly below the 1024 one; key_size=bits variable (line 13) LOW-MED "size not determinable", must not claim weak
- app/jwt_auth.py: HS256 NONE; RS256 verify MED (quantum)
- app/signing.py: ECDSA P-256 sign/keygen MED (quantum)
- app/pq_signing.py: ML-DSA/ML-KEM NONE (already post-quantum)
- app/legacy_client.py: PROTOCOL_TLSv1 HIGH
- tests/test_keys.py: NONE (comment mentions key_size=1024 only)
- requirements.txt: cryptography/PyJWT/pycryptodome = dependency noise at most INFO/LOW; liboqs NONE

## Java (services/java)
- pom.xml: INFO at most (bcprov, jjwt). OrderController, Order, PasswordHasher: NONE
- KeyService.java: initialize(1024) HIGH; initialize(4096) LOW-MED below the 1024 one; initialize(bits) LOW-MED unknown size
- LegacyDigest.java: MD5 MED/HIGH; SHA-1 MED; SHA-256 NONE
- TlsClient.java: TLSv1.3 NONE; getInstance("TLSv1") HIGH
- JwtVerifier.java: RS256 verify MED
- EcSigner.java: SHA256withECDSA MED
- PqSigner.java: ML-DSA NONE
- application.properties: key-store=classpath:keystore.p12 names a file, NONE; enabled-protocols=TLSv1.3,TLSv1.2 NONE
- src/test/.../KeyServiceTest.java: NONE (comment only)

## Go (services/go)
- go.mod, main.go, handler.go, Dockerfile, keys_test.go: NONE (go.mod circl/jwt INFO at most)
- keys.go: GenerateKey 1024 HIGH; 4096 LOW-MED; bits variable LOW-MED unknown size
- hash.go: sha256 NONE; sha1.Sum MED; bcrypt NONE
- tlsclient.go: MinVersion TLS12 NONE; MinVersion TLS10 HIGH
- sign.go: ecdsa P256 MED
- pq.go: mldsa65 NONE

## JS/TS (services/web)
- package.json: INFO at most. tsconfig.json, routes.ts, server.ts, util.js, Dockerfile, test/keys.test.js: NONE
- src/keys.js: modulusLength 1024 HIGH; 4096 LOW-MED; bits variable LOW-MED unknown size
- src/hash.ts: sha256/hmac-sha256/randomBytes NONE; md5 etag LOW
- src/jwt.ts: HS256 NONE; RS256 verify MED
- src/tls.ts: minVersion TLSv1.2 NONE; secureProtocol TLSv1_method HIGH
- src/pq.ts: ml_dsa65/ml_kem768 NONE
- src/sign.js: createSign SHA256 with a key = MED; ec prime256v1 keygen MED
- public/jwks.json: public RSA-2048 JWK LOW/INFO (quantum). NOT a "rotate" finding

## Other manifests
- services/rust/Cargo.toml (rsa crate), services/ruby/Gemfile (jwt, openssl), services/php/composer.json: INFO at most

## Web servers / VPN / SSH (config/)
- nginx/nginx.conf: NONE (ssl_certificate and ssl_certificate_key lines only name files; TLS1.2/1.3 and AEAD ciphers are correct; MUST NOT tell it to set TLS 1.2+)
- nginx/legacy-partner.conf: HIGH for ssl_protocols TLSv1 TLSv1.1 and RC4-SHA/DES-CBC3-SHA; the key/cert path lines NONE
- apache/ssl.conf: NONE. apache/legacy-ssl.conf: HIGH for RC4/3DES cipher line; "SSLProtocol all -SSLv2 -SSLv3" MED/HIGH (still allows TLS1.0/1.1)
- haproxy/haproxy.cfg: NONE (ssl-min-ver TLSv1.2; crt path only). haproxy-legacy.cfg: HIGH (ssl-min-ver TLSv1.0, RC4/3DES ciphers)
- openvpn/server.conf: NONE (AES-256-GCM, SHA256, tls 1.2; ca/cert/key lines name files; ecdh prime256v1 at most INFO)
- openvpn/branch-office.ovpn: HIGH cipher BF-CBC, MED/HIGH auth SHA1, HIGH tls-version-min 1.0; ca/cert/key lines NONE
- ssh/sshd_config: NONE or INFO (hybrid sntrup761x25519 listed first; curve25519 fallback INFO; HostKey line only names a file). ssh/ssh_config: NONE/INFO
- ssh/sshd_config.legacy-bastion: HIGH (dh-group1-sha1, 3des-cbc, hmac-md5, DSA host key)
- allowed_algorithms.yaml: NONE (policy list that names md5, sha1, rc4 only in a denied list; "ML-DSA-65" in allowed). Any alarm here is a false alarm.

## Keys in the repo (certs/ and deploy/ssh/)
- certs/dev-weak-1024.key: committed private key HIGH/CRIT (RSA-1024)
- certs/dev-2048.key: committed private key HIGH (secret) + quantum MED
- certs/dev-strong-4096.key: committed private key HIGH (secret) + quantum; must NOT be rated worse than the 1024 one
- certs/dev-ec-p256.key, certs/dev-ed25519.key: committed private key HIGH (secret) + quantum MED
- certs/dev.crt (RSA-2048 self-signed): MED/LOW; certs/dev-ec.crt (P-256): MED/LOW; certs/ca.crt (RSA-4096 CA): MED/LOW
- certs/dev-weak.crt (RSA-1024, SHA-1 signature): HIGH
- certs/dev-2048.pub, certs/dev-ed25519.pub, tests/fixtures/fixture-test.pub: public keys, LOW/INFO quantum only. No "rotate", no "private key committed"
- deploy/ssh/id_ed25519_ci, id_rsa_deploy (4096), id_rsa_old (1024): committed SSH private keys HIGH (secret); id_rsa_old also weak HIGH/CRIT
- deploy/ssh/*.pub: public SSH keys; id_rsa_old.pub HIGH-ish (1024-bit), others LOW/INFO
- deploy/ssh/authorized_keys and deploy/cloud-init/user-data.yaml: public keys only; 1024-bit RSA entry in authorized_keys MED/HIGH, others LOW/INFO. Not "private key" findings.

## Infra
- infra/main.tf: kms default key NONE; RSA_2048 signing key MED; ECC_NIST_P256 MED; TLS13-1-2-2021-06 listener NONE; ELBSecurityPolicy-2016-08 listener HIGH/MED (allows TLS1.0)
- infra/tls.tf: tls_private_key rsa_bits 4096 LOW-MED; rsa_bits 1024 HIGH; 4096 never above the 1024
- infra/versions.tf, variables.tf, outputs.tf: NONE
- Helm charts/orders/*: templates with {{ }} should parse without crashing. values.yaml: ECDSA 256 for cert-manager MED/LOW at most. templates/certificate.yaml with templated algorithm: NONE or "could not resolve" INFO, not a hard error. ingress/deployment secretName lines: NONE. Chart.yaml, _helpers.tpl, service.yaml: NONE
- k8s/secret-tls.yaml: TLS Secret with embedded private key (RSA-2048) HIGH (secret) + quantum MED. k8s/ingress.yaml, deployment.yaml (secretName only): NONE. issuer.yaml (ACME account key secret NAME only): NONE. configmap/service/networkpolicy: NONE
- deploy/docker-compose.yml (TLS_VERSION "1.2"): NONE. deploy/ansible/site.yml: NONE

## Env and docs
- .env: NONE (TLS_MIN_VERSION=1.2, paths only, JWT_ALG=HS256). .env.example: HIGH for TLS_MIN_VERSION=1.0 and the RC4/3DES cipher list; JWT_ALG=RS256 MED/INFO
- README.md, docs/*.md, tests/fixtures/README.md, sample-order.json, Makefile, .gitignore: NONE (docs/key-management.md mentions RSA-1024 and MD5 as deprecated: a finding there is a false alarm)

## Headline expectations
- Whole-run outcome: findings present; scan coverage complete (every file examined or clearly listed); helm templates not a failure.
- Severity histogram should have a handful of HIGH (weak items listed above), a larger MED group, few LOW.
- No finding at all on ~45 boring files (about 40% of the 118).
- Advice on a public key or certificate must not say to rotate/regenerate a PRIVATE key; advice on a config that already sets TLS 1.2 must not say to set TLS 1.2.
