#!/bin/sh
set -eu
S=/saida/proxy
mkdir -p "$S" /troca

# chave do servidor cifrada com senha (o nginx a lerá via ssl_password_file)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -aes-256-cbc -pass env:SENHA_SERVIDOR -out "$S/servidor.key"
openssl req -new -key "$S/servidor.key" -passin env:SENHA_SERVIDOR \
  -subj "/CN=mensageiro.lab" -out /troca/servidor.csr

/ac/scripts/emitir.sh servidor servidor

# certificado do servidor seguido da intermediária
cat /troca/servidor.crt.pem /dados/inter/inter.pem > "$S/servidor.crt"
printf '%s' "$SENHA_SERVIDOR" > "$S/servidor.pass"
chmod 400 "$S/servidor.key" "$S/servidor.pass"
echo "Servidor pronto em $S"