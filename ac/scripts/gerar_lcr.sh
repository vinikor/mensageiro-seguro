#!/bin/sh
set -eu
D=/dados/inter

openssl ca -config /ac/openssl/intermediaria.cnf -gencrl \
  -out "$D/inter.crl.pem" -passin env:SENHA_AC_INTER

# arquivo único com as duas LCRs (o nginx exige as duas)
cat "$D/inter.crl.pem" /dados/raiz/raiz.crl.pem > /troca/lcr.pem
cp /troca/lcr.pem /saida/proxy/lcr.pem
cp /dados/inter/cadeia.pem /saida/proxy/cadeia.pem
echo "LCR gerada e publicada (/troca/lcr.pem e /saida/proxy/lcr.pem)"