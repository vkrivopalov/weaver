#!/bin/bash
# Generate test certificates for weaver TLS testing
set -e

CERT_DIR="$(dirname "$0")"
cd "$CERT_DIR"

echo "=== Cleaning up old certificates ==="
rm -f *.pem *.key *.crt *.csr *.srl *.ext *.password

echo "=== Generating CA certificate ==="
openssl genrsa -out ca.key 2048
openssl req -new -x509 -days 3650 -key ca.key -out ca.crt \
    -subj "/C=US/ST=Test/L=Test/O=WeaverTest/CN=WeaverTestCA"

echo "=== Generating server certificate ==="
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr \
    -subj "/C=US/ST=Test/L=Test/O=WeaverTest/CN=localhost"

# Create extensions file for SAN (Subject Alternative Name)
cat > server.ext << EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out server.crt -days 3650 \
    -extfile server.ext

echo "=== Generating client certificate (for mTLS tests) ==="
openssl genrsa -out client.key 2048
openssl req -new -key client.key -out client.csr \
    -subj "/C=US/ST=Test/L=Test/O=WeaverTest/CN=TestClient"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out client.crt -days 3650

echo "=== Generating self-signed certificate (for negative tests) ==="
openssl genrsa -out self-signed.key 2048
openssl req -new -x509 -days 3650 -key self-signed.key -out self-signed.crt \
    -subj "/C=US/ST=Test/L=Test/O=Unknown/CN=localhost"

echo "=== Generating password-protected server key ==="
openssl genrsa -aes256 -passout pass:testpassword -out server-encrypted.key 2048
openssl req -new -key server-encrypted.key -passin pass:testpassword -out server-encrypted.csr \
    -subj "/C=US/ST=Test/L=Test/O=WeaverTest/CN=localhost"
openssl x509 -req -in server-encrypted.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out server-encrypted.crt -days 3650 \
    -extfile server.ext
echo "testpassword" > server.password

# Set proper permissions for key files
chmod 600 *.key
chmod 600 *.password

# Cleanup intermediate files
rm -f *.csr *.srl *.ext

echo "=== Certificates generated successfully ==="
ls -la *.crt *.key *.password 2>/dev/null || true
