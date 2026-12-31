#!/usr/bin/env bash
# Generates the throwaway PKI for the lab under $LAB_DIR/pki (EC P-256).
# Server cert: serverAuth EKU. Client cert: clientAuth EKU. tls-crypt key.

generate_pki() {
  local d="$LAB_DIR/pki"
  rm -rf "$d"
  mkdir -p "$d"
  (
    cd "$d" || exit 1
    openssl ecparam -name prime256v1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -sha256 -days 3650 \
      -subj "/CN=ovl-lab-ca" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out ca.crt

    openssl ecparam -name prime256v1 -genkey -noout -out server.key
    openssl req -new -key server.key -subj "/CN=ovl-lab-server" -out server.csr
    printf '%s\n' \
      "basicConstraints=CA:FALSE" \
      "keyUsage=critical,digitalSignature" \
      "extendedKeyUsage=serverAuth" \
      "subjectAltName=DNS:ovl-lab-server,IP:198.51.100.10,IP:198.51.100.11" >server.ext
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
      -sha256 -days 3650 -extfile server.ext -out server.crt

    openssl ecparam -name prime256v1 -genkey -noout -out client.key
    openssl req -new -key client.key -subj "/CN=ovl-lab-client" -out client.csr
    printf '%s\n' \
      "basicConstraints=CA:FALSE" \
      "keyUsage=critical,digitalSignature" \
      "extendedKeyUsage=clientAuth" >client.ext
    openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
      -sha256 -days 3650 -extfile client.ext -out client.crt

    openvpn --genkey tls-crypt tls-crypt.key
    rm -f ./*.csr ./*.ext
    chmod 600 ./*.key ./tls-crypt.key
  )
}
