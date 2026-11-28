#!/bin/sh
set -eu
# uso: revogar.sh <numero-de-serie-em-hex>
SERIAL=$(echo "${1:?informe o número de série}" | tr 'a-f' 'A-F')
CERT="/dados/inter/newcerts/${SERIAL}.pem"
[ -f "$CERT" ] || { echo "Número de série não encontrado: $SERIAL"; exit 1; }

openssl ca -config /ac/openssl/intermediaria.cnf -revoke "$CERT" \
  -crl_reason cessationOfOperation -passin env:SENHA_AC_INTER
/ac/scripts/gerar_lcr.sh
echo "Certificado $SERIAL revogado"