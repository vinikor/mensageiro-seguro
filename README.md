# Mensageiro Seguro com Docker

- **Transporte (TLS 1.3 + mTLS):** controla quem entra. Só quem tem
  certificado emitido pela AC do projeto chega ao servidor.
- **Mensagem (E2EE + assinatura):** protege o conteúdo do remetente ao
  destinatário, mesmo que o servidor seja comprometido.

Tecnologias: Docker Compose, Python 3.12, `cryptography` 43.0.3, Flask,
nginx 1.27, OpenSSL.

## Arquitetura

    cliente (alice/bruno/eva) --HTTPS+mTLS:8443--> proxy (nginx) --HTTP--> servidor
                                                      ^
    ac (raiz + intermediária) --certificados e LCR----+

| Serviço | Papel |
|---|---|
| `ac` | AC raiz (P-384, uso único) e AC intermediária (P-256) que emite e revoga certificados |
| `proxy` | Termina o TLS 1.3, exige certificado de cliente, aplica a LCR, repassa a identidade ao servidor |
| `servidor` | Guarda o diretório de chaves públicas e as caixas de entrada (só dados públicos ou cifrados) |
| `cliente` | Gera as chaves, valida chaves alheias, cifra, assina, verifica e decifra |

Só o `proxy` publica porta (8443). O `servidor` usa `expose`, então não é
alcançável do hospedeiro.

## Como subir e testar

Requisitos: Docker com Docker Compose. Em Windows, use WSL ou Git Bash para
os scripts `.sh`.

    cp .env.example .env          # edite: senhas e matrícula
    docker compose up -d --build
    ./testar.sh                   # recria a AC do zero e executa 38 testes

O `.env` não é versionado. Chaves, senhas e volumes de dados também não.

## Passo a passo manual

1. Criar a infraestrutura de chaves públicas:

        docker compose exec ac /ac/scripts/criar_raiz.sh
        docker compose exec ac /ac/scripts/criar_intermediaria.sh
        docker compose exec ac /ac/scripts/gerar_servidor.sh

2. Registrar um usuário (gera as chaves e o CSR) e emitir o certificado:

        docker compose exec cliente python mensageiro.py registrar alice
        docker compose exec ac /ac/scripts/emitir.sh usuario alice

3. Publicar a LCR e reiniciar o proxy (ele só sobe com certificados):

        docker compose exec ac /ac/scripts/gerar_lcr.sh
        docker compose restart proxy

4. Publicar o pacote de chaves e consultar o diretório:

        docker compose exec cliente python mensageiro.py publicar alice
        docker compose exec cliente python mensageiro.py diretorio alice

5. Enviar e receber mensagens:

        docker compose exec cliente python mensageiro.py enviar alice bruno "texto"
        docker compose exec cliente python mensageiro.py receber bruno

6. Executar os ataques da Eva:

        docker compose exec cliente python mensageiro.py atacar todos
        docker compose exec cliente python mensageiro.py atacar <cenario>

7. Revogar um certificado:

        docker compose exec ac openssl x509 -in /troca/eva.crt.pem -noout -serial
        docker compose exec ac /ac/scripts/revogar.sh <SERIAL>
        docker compose exec proxy nginx -s reload
        docker compose exec cliente python mensageiro.py atacar revogado

Cenários de ataque: `sem-certificado`, `ac-falsa`, `publicar-como-bruno`,
`ler-servidor`, `adulterar`, `redirecionar`, `repetir`, `falsificar`,
`trocar-chave`, `revogado`.

## Estrutura do repositório

    docker-compose.yml
    .env.example         modelo das variáveis (senhas e matrícula)
    testar.sh            testes automatizados (38 testes)
    ac/                  Dockerfile, configs OpenSSL e scripts da AC
    proxy/nginx.conf     TLS 1.3, mTLS, LCR e cabeçalhos de identidade
    servidor/app.py      API: diretório de chaves e caixas de entrada
    cliente/
      mensageiro.py      interface de linha de comando
      cripto.py          funções criptográficas
      rede.py            sessão HTTPS com mTLS
      ataques.py         cenários de ataque da Eva

## O que protege cada exigência

| Exigência | O que impede |
|---|---|
| AC raiz + intermediária | A raiz fica fora do uso diário; a intermediária emite |
| Revogação (LCR) | Funcionário desligado perde o acesso sem esperar o vencimento |
| TLS 1.3 + mTLS | Ninguém na rede lê o tráfego; só funcionários com certificado entram |
| X25519 + HKDF + AES-GCM | Provedor e TI guardam apenas envelopes ilegíveis |
| Chave efêmera por mensagem | Cada mensagem tem a sua chave AES |
| Assinatura Ed25519 | Prova quem enviou e impede que o remetente negue |
| AAD + verificação do destinatário | Impede redirecionar um envelope a outra pessoa |
| Id e carimbo de tempo | Impede repetição (replay) |
| Fixação de chaves | Troca de chave no servidor é detectada pelo cliente |
| scrypt + AES-GCM em repouso | Furto do disco não entrega as chaves |
| Contêineres isolados | Único ponto de entrada é o proxy, que exige certificado |

## Decisões da Etapa 5

**Por que a chave X25519 é efêmera.** As chaves efêmeras permitem gerar uma
chave AES independente para cada mensagem, limitando o impacto do vazamento
de uma chave individual. Elas não impedem que mensagens antigas sejam
comprometidas caso a chave privada permanente do destinatário vaze.

**Por que o cabeçalho entra como AAD e não é cifrado.** O AAD permite
autenticar informações que precisam permanecer visíveis, como remetente e
destinatário (o servidor precisa lê-los para entregar). Qualquer alteração
nesses dados é detectada na verificação do AES-GCM.

**Por que se assina o texto cifrado e não o texto claro.** Assinar o texto
cifrado permite que o destinatário verifique autenticidade e integridade
antes de decifrar, reduzindo a exposição a ataques de oráculo de
decifragem. Além disso, uma assinatura do texto claro permitiria testar
palpites sobre o conteúdo a quem tivesse a chave pública do remetente.

**Por que remetente e destinatário entram no `info` da HKDF.** O `info`
associa a chave derivada ao contexto da comunicação (protocolo, remetente e
destinatário), evitando que uma chave seja reutilizada em outro contexto.

## Limitações

- **Metadados visíveis:** o servidor vê quem fala com quem, quando e o
  tamanho aproximado. Escondê-los exige técnicas fora do escopo do trabalho.
- **Sem sigilo futuro:** se a chave X25519 permanente de um destinatário
  vazar, as mensagens antigas dele podem ser decifradas. Resolver exigiria
  um ratchet de chaves, como no protocolo Signal.
- **Rede interna Docker:** o contêiner `cliente` alcança `servidor:5000`
  diretamente e poderia forjar os cabeçalhos `X-SSL-*`. O servidor não é
  alcançável do hospedeiro.
- **LCR com validade de 7 dias:** vencida, o proxy recusa todos os
  certificados. Gerar de novo com `gerar_lcr.sh` e recarregar o nginx.
- **O nginx só lê a LCR ao iniciar ou recarregar:** após revogar, é
  necessário `nginx -s reload`.
- **Senhas de teste** do `testar.sh` servem só para o laboratório.

## Referências

RFC 8446 (TLS 1.3), RFC 5280 (X.509 e LCR), RFC 7748 (X25519), RFC 5869
(HKDF), RFC 8032 (Ed25519), RFC 7914 (scrypt), NIST SP 800-38D (GCM),
documentação da biblioteca `cryptography` e do nginx.
