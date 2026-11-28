# Pre-scan expectations — immutable

Written before any scanner invocation. Lines are 1-based. Safe inventory rows may be absent or informational/secure; safe crypto must not be a warning. Dependency detections describe capability, not proof of usage. Whole-file expectations cover non-crypto lines: no invented operations. Config heuristics marked exploratory are not unconditional correctness failures.

| File | Expected lines, severity and advice |
|---|---|
| `README.md` | No cryptographic finding from explanatory prose. |
| `.gitignore` | No findings. |
| `src/python/relay.py` | L7 MD5 and SHA-1 high, both distinct; L8 SHA-256 safe/info; L9 HMAC-SHA256 safe/info, preserve keyed MAC; L10 RSA high => ML-DSA for signing; L11 ECC high; L12 X25519 high => ML-KEM exchange; L13 DH high => ML-KEM; L14 AES-128 ECB high/critical for mode; L15 AES-256 GCM safe/info. Imports and return must not invent operations. |
| `src/java/RelayCrypto.java` | L6 MD5 high resolved constant field initializer; L9 MD5 and SHA-1 high distinct; L10 HMAC safe/info preserve MAC; L11 ECB high; L12 GCM no weak-mode finding (size unknown); L13 DH, L14 ECDH, L15 X25519 high exchange-specific ML-KEM advice; L16 ML-DSA safe/info; L17 RSA high. |
| `src/go/relay.go` | L15 MD5 and SHA-1 high; L16 HMAC-SHA256 safe/info; L17 RSA high; L18 X25519 high; L19 AES-256 safe/info; L20 GCM safe/info; L21 TLS1.2 medium/high migration context, X25519 and P256 classical exchange high; no extra crypto use rows at assignment L22. |
| `src/js/relay.js` | L5 MD5/SHA1 high including aliases and constant propagation; L6 HMAC safe/info; L7 RSA high; L8 X25519 high ML-KEM; L9 AES256-GCM safe/info; L10 AES128-ECB high/critical. No return-line findings. |
| `src/js/pq.ts` | L2 ML-DSA and L3 ML-KEM safe/info, no vulnerable classical label; L4 uses PQ signer, no RSA inference. |
| `src/js/compat.jsx` | L2 MD5 high, consistent across all advertised extensions. |
| `src/js/compat.tsx` | L2 MD5 high, consistent across all advertised extensions. |
| `src/js/compat.mjs` | L2 MD5 high, consistent across all advertised extensions. |
| `src/js/compat.cjs` | L2 MD5 high, consistent across all advertised extensions. |
| `docs/checksum.py` | L2 MD5 high or explicitly documented contextual reduction, never silently omitted. |
| `examples/checksum.py` | L2 MD5 high or explicitly documented contextual reduction, never silently omitted. |
| `tests/checksum.py` | L2 MD5 high or explicitly documented contextual reduction, never silently omitted. |
| `infra/keys.tf` | L2 RSA2048 high; L8-9 RSA2048 high; L16 ECDSA P256 high; L21 AES256 GCM safe/info; L24 ML-DSA safe/info. Anchor resource line allowed if properties accurately represented. |
| `infra/relay.tfvars` | L1 legacy TLS high; L2 RSA inventory if meaningful generic variables supported; coverage exploratory. |
| `infra/cloudformation.yaml` | L6 RSA high, L12 legacy TLS policy high/medium. |
| `infra/kubernetes.yaml` | L6 3DES high/critical separate from strong AES256 suite; L9 TLS secret reference inventory. |
| `charts/relay/templates/certificate.yaml` | L8-9 RSA2048 high; cert-manager template recognized. |
| `Dockerfile` | L2 TLS1.0 high if ENV supported; L3 RSA2048 high. |
| `infra/compose.yml` | L5 TLS1.0 high. |
| `infra/ansible.yml` | L6-7 RSA2048 high. |
| `infra/cloud-init.yml` | L3 RSA2048 high. |
| `mesh/istio.yaml` | L6 mTLS inventory may be high classical/medium migration; must not claim STRICT disables TLS. |
| `mesh/linkerd.yaml` | L6 ECDSA high if recognized; otherwise no invented explicit algorithm. |
| `mesh/envoy.yaml` | L11 TLS1.0 high; L12 X25519/P256 exchange high => ML-KEM. |
| `mesh/consul.yml` | L4 TLS1.0 high; no invented RSA when no key given. |
| `config/openssl.cnf` | L3 SHA1 high; L5 legacy TLS high; L6 disabled security floor risk. |
| `config/pkcs11.cfg` | L3 RSA high, PKCS11 mechanism context. |
| `config/sunpkcs11.cfg` | L3 ECDSA high plus AES-GCM safe/unknown size, separate algorithms. |
| `config/softhsm2.conf` | L2 RSA high + AES-GCM separate safe/unknown. |
| `config/java.security` | L1 disabled weak algorithms must not be treated as active crypto. |
| `config/nginx.conf` | L5 TLS1.0 high; L6 RSA/ECDHE high, 3DES high/critical; L7 X25519/P256 high exchange, not RSA. |
| `config/apache.conf` | L2 excludes legacy protocols, no claim active TLS1.0; L3 classical RSA/ECDHE high. |
| `config/haproxy.cfg` | L3 X25519/P256 high exchange; L4 classical RSA/ECDHE high; L2 TLS1.2 not TLS1.0. |
| `config/wireguard.conf` | WireGuard implies X25519 classical exchange; inventory high/medium without key body. |
| `config/ipsec.conf` | L3 finite-field DH high, L4 AES256GCM safe. |
| `config/cargo.ovpn` | L5 TLS1.0 high; L3 AES256GCM safe; auth SHA256 not bare weak hash. |
| `config/.env` | L1 TLS1.0 high; L2 RSA signature high; L3 AES256GCM safe. |
| `config/sshd_config` | L1 Ed25519 high signature; L2 X25519 and DH high exchange; L3 AES256GCM safe. |
| `config/ssh_config` | L3 RSA and Ed25519 high signatures; L4 X25519 high exchange. |
| `src/java/application.yml` | L2 config provenance for Java use; RSA/SHA1 high if independently supported. |
| `src/java/application.properties` | L1 MD5 used by Spring client; L2 keystore reference inventory, contents unknown. |
| `src/java/SpringRelay.java` | L6 MD5 high resolved from application.properties, advice about hash not signature. |
| `deps/requirements.txt` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/Pipfile` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/pyproject.toml` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/package.json` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/pom.xml` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/build.gradle` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/build.gradle.kts` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/go.mod` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/Cargo.toml` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/Gemfile` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/composer.json` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `deps/Harbor.csproj` | Dependency inventory expected; distinguish library capability from demonstrated vulnerable operation. TPM library is inventory, not proof of a particular key. Exact active algorithm unknown. |
| `src/python/tokens.py` | L8 RS256 high signature=>ML-DSA; L9 HS256 HMAC safe/info preserve MAC; L10 RSA-OAEP high encryption=>ML-KEM wrapping, A256GCM safe; L11 RSA signature high; L13 TPM RSA high; L14 KMS reference inventory/RSA high, not key contents. |
| `src/go/tpm.go` | L3 TPM RSA high or inventory, no fabricated key length. |
| `config/saml.xml` | L3 RSA-OAEP high encryption, distinguish signature descriptor from encryption method. |
| `config/saml.json` | L1 RSA-SHA1 and SHA1 high. |
| `config/saml.yaml` | L2 RSA signature high. |
| `assets/embedded.txt` | L2 embedded RSA2048 certificate high; redact body in output. |
| `infra/secret.yml` | L6 RSA2048 private key high and L7 RSA2048 certificate high; never leak base64 content. |
| `assets/jwks.json` | L4 RSA kty high, RS256 signing context; no key body in finding text. |
| `assets/cargo.cer` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/cargo.crt` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/cargo.der` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/cargo.key` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/cargo.pem` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/harbor.p12` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/harbor_ssh` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/harbor_ssh.pub` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `assets/private.der` | L1/header inventory: RSA2048 high (cert/key), Ed25519 high (SSH), p12 opaque reference only; never emit body. DER must be parsed rather than silently treated as generic binary. |
| `.github/workflows/pqc-scan.yml` | Workflow configuration, no crypto operation finding. |
