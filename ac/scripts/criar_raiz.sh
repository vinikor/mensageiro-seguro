#!/bin/sh
set -eu
D=/dados/raiz
[ -f "$D/raiz.pem" ] && { echo "A raiz já existe."; exit 1; }

mkdir -p "$D/private" "$D/newcerts"
touch "$D/index.txt"
echo 1000 > "$D/serial"
echo 1000 > "$D/crlnumber"
chmod 700 "$D/private"

# chave P-384 cifrada com senha
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -aes-256-cbc -pass env:SENHA_AC_RAIZ -out "$D/private/raiz.key"
chmod 400 "$D/private/raiz.key"

# certificado autoassinado, 10 anos
openssl req -new -x509 -key "$D/private/raiz.key" -passin env:SENHA_AC_RAIZ \
  -sha384 -days 3650 -config /ac/openssl/raiz.cnf -extensions v3_raiz \
  -subj "/CN=AC Raiz Mensageiro ${MATRICULA}" -out "$D/raiz.pem"

echo "Raiz criada em $D/raiz.pem"