# Mensageiro Seguro com Docker

Projeto final de Criptografia Aplicada, PUC Goiás. <seu nome> — matrícula <sua matrícula>.

Mensageiro para a Rede Cerrado Saúde (cenário fictício): mensagens cifradas
de ponta a ponta e assinadas, servidor acessível só por HTTPS com mTLS e
infraestrutura de chaves públicas própria (AC raiz + intermediária).

## Como subir e testar

Requisitos: Docker com Docker Compose.

    cp .env.example .env        # edite: senhas e matrícula
    docker compose up -d --build
    ./testar.sh                 # recria a AC do zero e roda 38 testes

Comandos do cliente (dentro do contêiner `cliente`):

    docker compose exec cliente python mensageiro.py registrar alice
    docker compose exec ac /ac/scripts/emitir.sh usuario alice
    docker compose exec cliente python mensageiro.py publicar alice
    docker compose exec cliente python mensageiro.py enviar alice bruno "texto"
    docker compose exec cliente python mensageiro.py receber bruno
    docker compose exec cliente python mensageiro.py atacar todos

Para revogar um certificado: `/ac/scripts/revogar.sh <serial>` no contêiner
`ac`, seguido de `docker compose exec proxy nginx -s reload`.

## Estrutura

>>> descreva em poucas linhas: ac/, proxy/, servidor/, cliente/ e o papel de cada um.

## Decisões da Etapa 5

**Por que a chave X25519 é efêmera.**
>>> sua resposta, com suas palavras.

**Por que o cabeçalho entra como AAD e não é cifrado.**
>>> sua resposta.

**Por que se assina o texto cifrado e não o texto claro.**
>>> sua resposta.

**Por que remetente e destinatário entram no `info` da HKDF.**
>>> sua resposta.

## Limitações

- **Metadados visíveis:** o servidor vê quem fala com quem, quando e o
  tamanho aproximado. Esconder isso exige técnicas fora do escopo.
- **Sem sigilo futuro:** se a chave X25519 permanente de um destinatário
  vazar, as mensagens antigas dele podem ser decifradas. Resolver exigiria
  um ratchet de chaves, como no Signal.
- **Rede interna:** dentro da rede Docker, o contêiner `cliente` alcança
  `servidor:5000` direto e poderia forjar os cabeçalhos `X-SSL-*`. O
  servidor não é alcançável do hospedeiro.
- **LCR com validade de 7 dias:** vencida, o proxy recusa todos os
  certificados. Gerar de novo com `gerar_lcr.sh` e recarregar o nginx.
- **Senhas de teste** do `testar.sh` não devem ser usadas fora do laboratório.