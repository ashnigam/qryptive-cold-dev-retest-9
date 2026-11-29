#!/usr/bin/env bash
# Ordinary setup script with key commands in it.
set -euo pipefail
ssh-keygen -t rsa -b 2048 -N "" -f ./tmp_id_rsa
openssl genrsa -out ./tmp.key 1024
openssl dgst -md5 ./artifact.tar.gz
echo "token secret key cert hash"
