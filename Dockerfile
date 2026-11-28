FROM alpine:3.21
ENV TLS_VERSION=TLSv1.0
RUN openssl genrsa -out /tmp/disposable.key 2048
