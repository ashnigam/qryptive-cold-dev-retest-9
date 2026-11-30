FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
ENV TLS_CERT_PATH=/etc/ssl/certs/acme.crt
ENV TLS_KEY_PATH=/etc/ssl/private/acme.key
USER 10001
CMD ["gunicorn", "-b", "0.0.0.0:8080", "app.routes:app"]
