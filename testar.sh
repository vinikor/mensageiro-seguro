#!/usr/bin/env bash
# Testes automatizados do Mensageiro Seguro.
# Uso (com os contêineres em execução): ./testar.sh
export MSYS_NO_PATHCONV=1          # Git Bash: evita que ele altere caminhos como /ac/scripts
cd "$(dirname "$0")" || exit 1

# senhas só de teste (nunca use estas em produção)
SA="senha-alice-teste"; SB="senha-bruno-teste"; SE="senha-eva-teste"
TOTAL=0; OK=0

checar() {   # $1 descrição  $2 saída  $3 texto que DEVE aparecer
  TOTAL=$((TOTAL+1))
  if printf '%s' "$2" | grep -q -- "$3"; then
    echo "OK       $1"; OK=$((OK+1))
  else
    echo "FALHOU   $1"; printf '%s\n' "$2" | head -n 5 | sed 's/^/           | /'
  fi
}

ac()   { docker compose exec -T ac "$@" 2>&1; }
cli()  { docker compose exec -T -e SENHA_ALICE="$SA" -e SENHA_BRUNO="$SB" -e SENHA_EVA="$SE" cliente "$@" 2>&1; }
mens() { cli python mensageiro.py "$@"; }

atacar() {   # passa se há linha "BLOQUEADO" e nenhuma "NÃO BLOQUEADO"
  local s; s=$(mens atacar "$1")
  TOTAL=$((TOTAL+1))
  if printf '%s' "$s" | grep -q '\] BLOQUEADO' && ! printf '%s' "$s" | grep -q 'NÃO BLOQUEADO'; then
    echo "OK       Ataque '$1' bloqueado"; OK=$((OK+1))
  else
    echo "FALHOU   Ataque '$1'"; printf '%s\n' "$s" | head -n 6 | sed 's/^/           | /'
  fi
}

echo "== Preparação: recriando a AC, o servidor e os usuários do zero =="
docker compose up -d >/dev/null 2>&1
ac sh -c 'rm -rf /dados/* /saida/proxy/* /troca/*' >/dev/null
cli sh -c 'rm -rf /dados/alice/* /dados/bruno/* /dados/eva/* /servidor/servidor.db*' >/dev/null
ac /ac/scripts/criar_raiz.sh >/dev/null
ac /ac/scripts/criar_intermediaria.sh >/dev/null
ac /ac/scripts/gerar_servidor.sh >/dev/null
for u in alice bruno eva; do
  mens registrar "$u" >/dev/null
  ac /ac/scripts/emitir.sh usuario "$u" >/dev/null
done
ac /ac/scripts/gerar_lcr.sh >/dev/null
docker compose restart proxy >/dev/null 2>&1
sleep 4

echo; echo "== Infraestrutura de chaves públicas =="
for c in servidor alice bruno eva; do
  s=$(ac openssl verify -CAfile /dados/raiz/raiz.pem -untrusted /dados/inter/inter.pem /troca/$c.crt.pem)
  checar "Certificado de $c valida até a raiz" "$s" ": OK"
done
s=$(ac openssl x509 -in /dados/inter/inter.pem -noout -ext basicConstraints)
checar "Intermediária tem pathlen:0" "$s" "pathlen:0"
s=$(ac openssl x509 -in /troca/alice.crt.pem -noout -ext extendedKeyUsage)
checar "Certificado de usuário tem clientAuth" "$s" "Client Authentication"
s=$(ac openssl x509 -in /troca/servidor.crt.pem -noout -ext subjectAltName)
checar "Certificado do servidor tem SAN mensageiro.lab" "$s" "DNS:mensageiro.lab"
ac sh -c 'sed "4s/^./&&/" /troca/alice.csr > /troca/adulterado.csr' >/dev/null
s=$(ac /ac/scripts/emitir.sh usuario adulterado)
checar "Emissão recusa CSR adulterado" "$s" "RECUSADO"
ac openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/m.key \
   -subj /CN=mallory -addext basicConstraints=critical,CA:TRUE -out /troca/mallory.csr >/dev/null
s=$(ac /ac/scripts/emitir.sh usuario mallory)
checar "Emissão recusa CSR com CA:TRUE" "$s" "CA:TRUE"

echo; echo "== HTTPS e mTLS =="
s=$(cli curl -sS --cacert /troca/raiz.pem https://mensageiro.lab:8443/saude)
checar "Acesso sem certificado de cliente é recusado" "$s" "No required SSL certificate"
s=$(cli sh -c 'echo | openssl s_client -connect mensageiro.lab:8443 -CAfile /troca/raiz.pem -tls1_3 2>&1')
checar "TLS 1.3 negociado" "$s" "Protocol *: TLSv1.3"
checar "Cadeia de três níveis verificada" "$s" "Verify return code: 0"
s=$(cli sh -c 'echo | openssl s_client -connect mensageiro.lab:8443 -CAfile /troca/raiz.pem -tls1_2 2>&1')
checar "TLS 1.2 é recusado" "$s" "Cipher is (NONE)\|alert"
checar "Servidor não é alcançável do hospedeiro" "$(curl -s -m 3 http://localhost:5000/saude 2>&1; echo "sem-resposta:$?")" "sem-resposta:[1-9]"

echo; echo "== Chaves dos usuários =="
s=$(mens publicar alice);  checar "Alice publica seu pacote de chaves" "$s" "publicado"
s=$(mens publicar bruno);  checar "Bruno publica seu pacote de chaves" "$s" "publicado"
s=$(mens diretorio alice); checar "Diretório lista Alice e Bruno" "$s" "alice, bruno"
s=$(cli grep -a -c PRIVATE /dados/alice/chaves.bin)
checar "Arquivo de chaves não tem trecho legível" "$s" "^0$"
s=$(docker compose exec -T -e SENHA_ALICE=errada cliente python mensageiro.py diretorio alice 2>&1)
checar "Senha incorreta é recusada" "$s" "Não foi possível abrir as chaves"
s=$(mens publicar eva --como bruno)
checar "Eva não publica chaves em nome de Bruno" "$s" "403"

echo; echo "== Mensagens ponta a ponta =="
s=$(mens enviar alice bruno "Resultado do exame: positivo")
checar "Alice envia mensagem a Bruno" "$s" "Mensagem enviada"
s=$(docker compose exec -T servidor grep -a -c "positivo" /dados/servidor.db 2>&1)
checar "Texto não aparece no banco do servidor" "$s" "^0$"
s=$(mens receber bruno)
checar "Bruno recebe e lê a mensagem de Alice" "$s" "\[alice\] Resultado do exame: positivo"
mens enviar bruno alice "Exame recebido, obrigado" >/dev/null
s=$(mens receber alice)
checar "Bruno responde e Alice lê" "$s" "\[bruno\] Exame recebido"
mens enviar alice bruno "texto igual" >/dev/null
mens enviar alice bruno "texto igual" >/dev/null
s=$(docker compose exec -T servidor python -c "import sqlite3,json;r=sqlite3.connect('/dados/servidor.db').execute('select envelope from mensagens order by seq desc limit 2').fetchall();print(len({json.loads(x[0])['cifrado'] for x in r}))" 2>&1)
checar "Mesmo texto gera envelopes diferentes" "$s" "^2$"
mens receber bruno --manter >/dev/null
s=$(mens receber bruno --manter)
checar "Reenvio do mesmo envelope é recusado" "$s" "mensagem repetida"
mens receber bruno >/dev/null      # limpa a caixa de entrada

echo; echo "== Ataques da Eva =="
mens enviar alice bruno "mensagem pendente" >/dev/null
for c in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar redirecionar repetir falsificar trocar-chave; do
  atacar "$c"
done

echo; echo "== Revogação =="
serial=$(ac openssl x509 -in /troca/eva.crt.pem -noout -serial | sed 's/serial=//' | tr -d '\r\n ')
s=$(ac /ac/scripts/revogar.sh "$serial")
checar "AC revoga o certificado de Eva" "$s" "revogado"
docker compose exec -T proxy nginx -s reload >/dev/null 2>&1; sleep 2
atacar revogado
s=$(mens diretorio alice)
checar "Alice continua conectando após a revogação" "$s" "alice, bruno"

echo; echo "Total: $OK/$TOTAL testes aprovados"
[ "$OK" -eq "$TOTAL" ]