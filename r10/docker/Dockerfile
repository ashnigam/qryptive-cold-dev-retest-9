FROM debian:bookworm-slim
# Retest 10 fixture. Generate the service identity at build time (throwaway).
RUN apt-get update && apt-get install -y --no-install-recommends openssl openssh-client ca-certificates && rm -rf /var/lib/apt/lists/*
RUN openssl genrsa -out /etc/ledger/server.key 2048
RUN openssl req -x509 -newkey rsa:4096 -sha1 -nodes -keyout /etc/ledger/tls.key -out /etc/ledger/tls.crt -days 365 -subj "/CN=ledger"
RUN ssh-keygen -t rsa -b 2048 -N "" -f /etc/ssh/ssh_host_rsa_key
RUN ssh-keygen -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
RUN openssl ecparam -name prime256v1 -genkey -noout -out /etc/ledger/ec.key
RUN openssl genpkey -algorithm ML-DSA-65 -out /etc/ledger/pq.key
RUN openssl dhparam -out /etc/ledger/dhparam.pem 1024
# To rotate by hand: ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key
COPY keys/ /app/keys/
COPY certs/ca-bundle.crt /usr/local/share/ca-certificates/
ENV API_TOKEN_FILE=/run/secrets/api_token
ENV SSH_KEY_PATH=/root/.ssh/id_rsa
ENV NODE_OPTIONS=--tls-min-v1.0
RUN update-ca-certificates && echo "keys copied; secret mounted at runtime"
CMD ["ledger", "--cert", "/etc/ledger/tls.crt", "--key", "/etc/ledger/tls.key"]
