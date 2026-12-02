#!/usr/bin/env bash
# Lab-only PKI: one ECDSA P-256 CA and one leaf with SANs for every lab host.
# Keys are lab material and will be published with the dataset (they protect nothing).
set -euo pipefail
cd "$(dirname "$0")/../lab"
mkdir -p certs && cd certs
[ -f ca.pem ] && { echo "certs exist; remove the generated certificate directory to regenerate"; exit 0; }
OPENSSL=${OPENSSL:-openssl}
$OPENSSL req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -keyout ca.key -out ca.pem -subj "/CN=pqclab test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
$OPENSSL req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=lab.test"
cat > leaf.ext <<X
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:kx01.lab.test,DNS:kx02.lab.test,DNS:pv01.lab.test,DNS:rt01.lab.test,DNS:rt03f.lab.test,DNS:rt03c.lab.test
X
$OPENSSL x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -out leaf.pem -extfile leaf.ext
chmod 644 *.key   # containers run nginx workers as nobody; lab material only
sha256sum ca.pem leaf.pem > SHA256SUMS
echo "lab certificates written"
