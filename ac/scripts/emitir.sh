#!/bin/sh
set -eu
# uso: emitir.sh <servidor|usuario> <nome>
TIPO="${1:?tipo}"; NOME="${2:?nome}"
D=/dados/inter
CSR="/troca/${NOME}.csr"
[ -f "$CSR" ] || { echo "CSR não encontrado: $CSR"; exit 1; }

# 1) prova de posse: a assinatura do CSR precisa conferir
openssl req -in "$CSR" -verify -noout 2>/dev/null \
  || { echo "RECUSADO: CSR inválido ou assinatura não confere"; exit 1; }

# 2) recusar CSR que peça CA:TRUE
if openssl req -in "$CSR" -noout -text | grep -q "CA:TRUE"; then
  echo "RECUSADO: o CSR pede CA:TRUE"; exit 1
fi

# o cnf referencia $ENV::EMAIL, então a variável precisa existir sempre
export EMAIL="${NOME}@cerradosaude.lab"

case "$TIPO" in
  servidor) ESPERADO="mensageiro.lab"; EXT=v3_servidor; DIAS=90 ;;
  usuario)  ESPERADO="$NOME"; EXT=v3_usuario; DIAS=365 ;;
  *) echo "tipo deve ser servidor ou usuario"; exit 1 ;;
esac
CN=$(openssl req -in "$CSR" -noout -subject -nameopt RFC2253 | sed -n 's/^subject=//p')
[ "$CN" = "CN=$ESPERADO" ] \
  || { echo "RECUSADO: nome comum '$CN' diferente do esperado 'CN=$ESPERADO'"; exit 1; }

# 4) emissão pela intermediária
OUT="/troca/${NOME}.crt.pem"
openssl ca -batch -config /ac/openssl/intermediaria.cnf \
  -extensions "$EXT" -days "$DIAS" -notext \
  -in "$CSR" -out "$OUT" -passin env:SENHA_AC_INTER

# certificados públicos para quem precisar
cp /dados/raiz/raiz.pem /dados/inter/cadeia.pem /troca/
echo "Emitido: $OUT"