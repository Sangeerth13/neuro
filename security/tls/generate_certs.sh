#!/bin/bash
# NeuroShield TLS Certificate Generator
# Generates self-signed CA + server + client certificates
# Run once from project root: bash security/tls/generate_certs.sh

set -e

CERT_DIR="$(dirname "$0")"
echo "[TLS] Generating certificates in: $CERT_DIR"

# ── 1. Certificate Authority (CA) ────────────────────────
echo "[TLS] Creating Certificate Authority..."
openssl genrsa -out "$CERT_DIR/ca.key" 2048

openssl req -new -x509 -days 3650 \
  -key "$CERT_DIR/ca.key" \
  -out "$CERT_DIR/ca.crt" \
  -subj "/C=IN/ST=Kerala/L=Kochi/O=NeuroShield/OU=Security/CN=NeuroShield-CA"

# ── 2. Server Certificate (for MQTT broker + Flask) ──────
echo "[TLS] Creating server certificate..."
openssl genrsa -out "$CERT_DIR/server.key" 2048

openssl req -new \
  -key "$CERT_DIR/server.key" \
  -out "$CERT_DIR/server.csr" \
  -subj "/C=IN/ST=Kerala/L=Kochi/O=NeuroShield/OU=Security/CN=localhost"

# Add Subject Alternative Names for localhost + 127.0.0.1
cat > "$CERT_DIR/server_ext.cnf" << 'EOF'
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name
[req_distinguished_name]
[v3_req]
subjectAltName = @alt_names
[alt_names]
DNS.1 = localhost
DNS.2 = neuroshield.local
IP.1  = 127.0.0.1
IP.2  = 0.0.0.0
EOF

openssl x509 -req -days 3650 \
  -in "$CERT_DIR/server.csr" \
  -CA "$CERT_DIR/ca.crt" \
  -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial \
  -out "$CERT_DIR/server.crt" \
  -extfile "$CERT_DIR/server_ext.cnf" \
  -extensions v3_req

# ── 3. Client Certificate (for MQTT clients) ─────────────
echo "[TLS] Creating client certificate..."
openssl genrsa -out "$CERT_DIR/client.key" 2048

openssl req -new \
  -key "$CERT_DIR/client.key" \
  -out "$CERT_DIR/client.csr" \
  -subj "/C=IN/ST=Kerala/L=Kochi/O=NeuroShield/OU=IoT/CN=neuroshield-client"

openssl x509 -req -days 3650 \
  -in "$CERT_DIR/client.csr" \
  -CA "$CERT_DIR/ca.crt" \
  -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial \
  -out "$CERT_DIR/client.crt"

# ── 4. Clean up CSR files ─────────────────────────────────
rm -f "$CERT_DIR"/*.csr "$CERT_DIR/server_ext.cnf"

# ── 5. Set permissions ────────────────────────────────────
chmod 600 "$CERT_DIR"/*.key
chmod 644 "$CERT_DIR"/*.crt

echo ""
echo "[TLS] Certificates generated:"
ls -la "$CERT_DIR"/*.crt "$CERT_DIR"/*.key
echo ""
echo "[TLS] Done. Certificate validity: 10 years"
echo "[TLS] CA fingerprint:"
openssl x509 -noout -fingerprint -in "$CERT_DIR/ca.crt"
