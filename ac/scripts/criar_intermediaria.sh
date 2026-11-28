#!/bin/sh
set -eu
R=/dados/raiz
D=/dados/inter
[ -f "$R/raiz.pem" ] || { echo "Crie a raiz primeiro."; exit 1; }
[ -f "$D/inter.pem" ] && { echo "A intermediária já existe."; exit 1; }

mkdir -p "$D/private" "$D/newcerts" "$D/csr" "$D/certs"
touch "$D/index.txt"
echo 2000 > "$D/serial"
echo 2000 > "$D/crlnumber"
chmod 700 "$D/private"

# chave P-256 cifrada e CSR
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -aes-256-cbc -pass env:SENHA_AC_INTER -out "$D/private/inter.key"
chmod 400 "$D/private/inter.key"
openssl req -new -key "$D/private/inter.key" -passin env:SENHA_AC_INTER \
  -subj "/CN=AC Intermediaria Mensageiro ${MATRICULA}" -out "$D/csr/inter.csr"

# a raiz assina (único uso da chave da raiz, junto com a LCR abaixo)
openssl ca -batch -config /ac/openssl/raiz.cnf -extensions v3_inter \
  -days 1825 -notext -in "$D/csr/inter.csr" -out "$D/inter.pem" \
  -passin env:SENHA_AC_RAIZ

# LCR da raiz (vazia, validade de 1 ano)
openssl ca -config /ac/openssl/raiz.cnf -gencrl \
  -out "$R/raiz.crl.pem" -passin env:SENHA_AC_RAIZ

# cadeia: intermediária + raiz
cat "$D/inter.pem" "$R/raiz.pem" > "$D/cadeia.pem"
echo "Intermediária criada em $D/inter.pem"