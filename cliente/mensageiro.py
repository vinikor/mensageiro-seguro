import argparse, getpass, os, sys, json
import cripto, rede
import time



def senha_de(usuario: str) -> str:
    # SENHA_ALICE etc. permitem automatizar o testar.sh; sem elas, pergunta
    return os.environ.get(f"SENHA_{usuario.upper()}") or getpass.getpass(f"Senha de {usuario}: ")


def arq_chaves(usuario: str) -> str:
    return f"/dados/{usuario}/chaves.bin"


def cmd_registrar(a):
    ch = cripto.gerar_chaves()
    cripto.salvar_chaves(arq_chaves(a.usuario), a.usuario, senha_de(a.usuario), ch)
    with open(f"/troca/{a.usuario}.csr", "wb") as f:
        f.write(cripto.criar_csr(ch["cert"], a.usuario))
    print(f"Chaves de {a.usuario} geradas e cifradas. CSR em /troca/{a.usuario}.csr")
    print("Agora a AC deve emitir o certificado; depois use o comando 'publicar'.")


def _abrir(usuario):
    ch = cripto.carregar_chaves(arq_chaves(usuario), usuario, senha_de(usuario))
    cert_pem = open(f"/troca/{usuario}.crt.pem", "rb").read()
    return ch, cert_pem, rede.sessao(cert_pem, ch["cert"])


def cmd_publicar(a):
    ch, cert_pem, s = _abrir(a.usuario)
    como = a.como or a.usuario          # --como só existe para testar o ataque
    pacote = cripto.montar_pacote(como, ch, cert_pem)
    r = s.put(f"{rede.URL}/chaves/{como}", json=pacote)
    if r.status_code == 200:
        print(f"Pacote de chaves de {como} publicado.")
    else:
        print(f"RECUSADO pelo servidor (HTTP {r.status_code}).")
        sys.exit(1)


def cmd_diretorio(a):
    _, _, s = _abrir(a.usuario)
    r = s.get(f"{rede.URL}/diretorio")
    print("Usuários no diretório:", ", ".join(r.json()))

def fixar(usuario, destino, impressao, aceitar):
    arq = f"/dados/{usuario}/fixadas.json"
    fixadas = json.load(open(arq)) if os.path.exists(arq) else {}
    if destino not in fixadas:
        fixadas[destino] = impressao
        print(f"Chave de {destino} fixada no primeiro uso ({impressao[:16]}...)")
    elif fixadas[destino] != impressao:
        print(f"ALERTA: as chaves de {destino} MUDARAM desde a última vez!")
        print(f"  fixada:  {fixadas[destino][:16]}...\n  recebida: {impressao[:16]}...")
        if not aceitar and input("Digite 'sim' para aceitar a nova chave: ") != "sim":
            print("Envio cancelado.")
            sys.exit(1)
        fixadas[destino] = impressao
    with open(arq, "w") as f:
        json.dump(fixadas, f)


def cmd_enviar(a):
    ch, _, s = _abrir(a.usuario)
    r = s.get(f"{rede.URL}/chaves/{a.destinatario}")
    if r.status_code != 200:
        print(f"Destinatário '{a.destinatario}' não encontrado.")
        sys.exit(1)
    try:
        pub = cripto.validar_pacote(r.json(), a.destinatario)
    except cripto.ErroPacote as e:
        print(f"ENVIO INTERROMPIDO: {e}")
        sys.exit(1)
    fixar(a.usuario, a.destinatario, cripto.impressao(pub), a.aceitar_troca)

    env = cripto.cifrar_mensagem(a.usuario, a.destinatario, a.texto, pub["x_pub"], ch["ed"])
    r = s.post(f"{rede.URL}/mensagens", json=env)
    print("Mensagem enviada." if r.status_code == 200
          else f"RECUSADO pelo servidor (HTTP {r.status_code}).")







def registrar_log(usuario, msg):
    with open(f"/dados/{usuario}/registro.log", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")


def _ler_json(arq, padrao):
    return json.load(open(arq)) if os.path.exists(arq) and os.path.getsize(arq) else padrao


def checar_fixada(usuario, nome, impr) -> bool:
    """Chave do remetente: fixa no primeiro uso; depois, só aceita a mesma."""
    arq = f"/dados/{usuario}/fixadas.json"
    fixadas = _ler_json(arq, {})
    if nome not in fixadas:
        fixadas[nome] = impr
        json.dump(fixadas, open(arq, "w"))
        return True
    return fixadas[nome] == impr


def processar(usuario, env, ch, s, vistos):
    cab = env["cabecalho"]
    remetente = cab["de"]

    # 1) o envelope é para mim?
    if cab["para"] != usuario:
        raise cripto.ErroEnvelope("destinatário não confere")

    # 2) pacote do remetente válido (cadeia, validade, LCR) e chave fixada
    r = s.get(f"{rede.URL}/chaves/{remetente}")
    if r.status_code != 200:
        raise cripto.ErroEnvelope("remetente desconhecido")
    pub = cripto.validar_pacote(r.json(), remetente)
    if not checar_fixada(usuario, remetente, cripto.impressao(pub)):
        raise cripto.ErroEnvelope("chave do remetente mudou (possível substituição)")

    # 3) assinatura, ANTES de decifrar
    cripto.conferir_assinatura(env, pub["ed_pub"])

    # 4) janela de tempo
    cripto.conferir_tempo(cab)

    # 5) proteção contra repetição
    if cab["id"] in vistos:
        raise cripto.ErroEnvelope("mensagem repetida")

    # 6) decifragem autenticada
    texto = cripto.decifrar_mensagem(env, ch["x"])
    vistos.add(cab["id"])
    return remetente, texto


def cmd_receber(a):
    ch, _, s = _abrir(a.usuario)
    r = s.get(f"{rede.URL}/mensagens")
    caixa = r.json() if r.status_code == 200 else []
    if not caixa:
        print("Nenhuma mensagem nova.")
        return

    arq_vistos = f"/dados/{a.usuario}/vistos.json"
    vistos = set(_ler_json(arq_vistos, []))

    for item in caixa:
        try:
            remetente, texto = processar(a.usuario, item["envelope"], ch, s, vistos)
            print(f"[{remetente}] {texto}")
            registrar_log(a.usuario, f"seq={item['seq']} aceita de {remetente}")
        except cripto.ErroPacote as e:
            print("[descartada] pacote do remetente inválido")
            registrar_log(a.usuario, f"seq={item['seq']} descartada: {e}")
        except cripto.ErroEnvelope as e:
            print(f"[descartada] {e}")
            registrar_log(a.usuario, f"seq={item['seq']} descartada: {e}")
        except Exception as e:
            print("[descartada] envelope malformado")
            registrar_log(a.usuario, f"seq={item['seq']} descartada (malformado): {e!r}")
        if not a.manter:
            s.delete(f"{rede.URL}/mensagens/{item['seq']}")

    json.dump(sorted(vistos), open(arq_vistos, "w"))



def cmd_atacar(a):
    import ataques          # importa aqui para evitar importação circular
    ataques.executar(a.cenario)



def main():
    p = argparse.ArgumentParser(prog="mensageiro.py")
    sp = p.add_subparsers(dest="cmd", required=True)

    for nome, fn in (("registrar", cmd_registrar), ("publicar", cmd_publicar),
                     ("diretorio", cmd_diretorio)):
        q = sp.add_parser(nome)
        q.add_argument("usuario")
        if nome == "publicar":
            q.add_argument("--como", help="(teste) publica com outro identificador")
        q.set_defaults(fn=fn)


    q = sp.add_parser("atacar")
    q.add_argument("cenario")
    q.set_defaults(fn=cmd_atacar)
    q = sp.add_parser("enviar")
    q.add_argument("usuario")
    q.add_argument("destinatario")
    q.add_argument("texto")
    q.add_argument("--aceitar-troca", action="store_true")
    q.set_defaults(fn=cmd_enviar)

    q = sp.add_parser("receber")
    q.add_argument("usuario")
    q.add_argument("--manter", action="store_true",
                   help="(teste) não remove os envelopes do servidor após ler")
    q.set_defaults(fn=cmd_receber)

    a = p.parse_args()
    try:
        a.fn(a)
    except cripto.ErroChaves as e:
        print(e)
        sys.exit(1)

if __name__ == "__main__":
    main()