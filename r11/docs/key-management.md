# Key management

Service keys are issued by the platform team. We do not commit private keys to this repo
(the files under `certs/` are throwaway development fixtures).

Policy: RSA-1024 and MD5 are deprecated; new code uses SHA-256 and ML-DSA where the partner
supports it. TLS config files only reference certificate paths such as `/etc/ssl/certs/acme.crt`;
the real files are mounted at deploy time.
