# r12 expectations (written before the first scan)

Scope: only r12/** (I will pass `paths: r12/**`). 77 files committed. Throwaway keys.
Readable by README: .py .java .go .ts, requirements.txt, pom.xml, go.mod(not present as dep), package.json, .tf, .yaml, Dockerfile, .conf, haproxy.cfg, sshd_config, ssh_config, .env.production, .pem/.crt/.key, application.properties.
NOT read per README: .env.example, authorized_keys, *.pub, sshd_config.old, haproxy-legacy.cfg. I expect the summary to say ~7 such files were seen and not read (.env.example, authorized_keys, 3x .pub, sshd_config.old, haproxy-legacy.cfg).

## Should be flagged (vulnerable/weak)
- python/shop/keys.py: RSA-1024 gen (line 4-5) HIGH/CRITICAL; RSA-2048 (line 7-8) quantum-vulnerable medium/high; EC P-256 quantum-vulnerable; Ed25519 quantum-vulnerable (lower).
- python/shop/etag.py: MD5 (line 5) weak hash, flagged; SHA-256 (line 8) not flagged.
- python/shop/legacy_cipher.py: DES3 and ARC4 flagged.
- python/shop/tlsclient.py: TLSv1 minimum + DES-CBC3-SHA flagged; TLS 1.3 context not flagged.
- python/shop/tokens.py: RS256 flagged (quantum), HS256 probably not/low.
- python/shop/passwords.py: SHA-1 flagged.
- java KeyService.java: RSA 1024 flagged high; RSA 3072 + EC 256 quantum-vulnerable.
- java Etag.java: MD5 flagged; SHA-256 not.
- java LegacyCrypto.java: DESede flagged; AES/GCM not.
- java TlsConfig.java: TLSv1 flagged; TLSv1.3 not.
- java Signer.java: SHA256withRSA quantum-vulnerable; SHA1withRSA flagged weak.
- java application.properties: TLSv1/3DES flagged.
- go cmd/api/main.go: RSA 1024 flagged, 2048 quantum-vulnerable.
- go internal/etag/etag.go: md5 flagged; sha256 not.  tls.go: VersionTLS10 flagged, TLS13 not.  des.go: 3DES flagged.
- ts/src/etag.ts md5 flagged; jwt.ts RS256 flagged; keys.ts rsa 1024 flagged, ed25519 quantum note; tls.ts TLSv1 + DES-CBC3-SHA flagged.
- nginx/legacy.conf: TLSv1/1.1, DES-CBC3-SHA, RC4 flagged.
- apache/legacy.conf: DES-CBC3-SHA, RC4-MD5 flagged; SSLProtocol all -SSLv3 (allows TLS1.0/1.1) flagged.
- haproxy/legacy/haproxy.cfg: ssl-min-ver TLSv1.0, DES-CBC3-SHA, RC4 flagged.
- ssh/sshd_config: diffie-hellman-group1-sha1, 3des-cbc, hmac-md5, ssh-rsa, ssh-dss flagged. (sshd_config.old: NOT read.)
- .env.production: TLSv1.0 / DES-CBC3-SHA flagged; HS256 maybe.
- k8s/deployment.yaml: TLSv1.0 env maybe flagged. k8s/ingress.yaml: TLSv1 TLSv1.1, DES-CBC3-SHA flagged.
- k8s/secret-tls.yaml: embedded RSA-1024 cert and private key flagged (key material!). Must not print the key.
- k8s/cert.yaml: RSA 2048 cert-manager Certificate (quantum-vulnerable).
- helm/shop/values.yaml: sslProtocols TLSv1.., DES-CBC3-SHA, keySize 1024 flagged (maybe). templates/ingress.yaml is a Helm template: likely not resolved.
- terraform/main.tf: aws_kms_key RSA_2048 and ECC_NIST_P256 quantum-vulnerable; ELBSecurityPolicy-TLS-1-0-2015-04 flagged high.
- certs/legacy-rsa1024.key + .crt: RSA-1024 flagged critical/high; certs/sha1-signed.crt: SHA-1 signature flagged; api-rsa2048 key/crt: quantum-vulnerable; edge-ec256: quantum-vulnerable; old-rsa3072.key quantum-vulnerable; signer-ed25519.key quantum-vulnerable (Ed25519).
- python/requirements.txt: pycryptodome/cryptography dependency note maybe; java pom bouncycastle; ts package.json jsonwebtoken, node-forge. Low/info.
- Dockerfile: pip install cryptography -> maybe info.

## Should be GOOD (no finding, or labelled positive)
- nginx/modern.conf (TLS 1.3 only, X25519MLKEM768): no finding; ideally recognised as post-quantum hybrid.
- apache/modern.conf: same.
- haproxy/prod/haproxy.cfg: TLS1.3 + X25519MLKEM768: no finding.
- ssh/modern/sshd_config: mlkem768x25519 + ed25519: no weakness. (Ed25519 host key may get a quantum note.)
- ssh/ssh_config: no weakness.
- nginx/ecdhe.conf and apache/ecdhe.conf (ECDHE AES-GCM, TLS1.2+): no weak finding; at most a "classical key exchange, not PQ" info.
- k8s/ingress-modern.yaml TLSv1.3: no finding.
- terraform listener "modern" ELBSecurityPolicy-TLS13-1-2-PQ-2025-09: no finding.
- nginx/cache.conf, python orders/inventory/app/tests, java Cart/Catalog, go util.go, ts index.ts, docs/README.md: no findings.
- SHA-256 uses, AES/GCM, TLS 1.3 clients: no finding.

## Not examined (README says not read)
.env.example, ssh/authorized_keys, ssh/*.pub (3), ssh/sshd_config.old, haproxy/legacy/haproxy-legacy.cfg, ssh private keys id_* (no extension; maybe not read), certs/*.key are read.
