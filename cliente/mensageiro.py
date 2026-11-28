import argparse, getpass, os, sys
import cripto, rede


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
    a = p.parse_args()
    try:
        a.fn(a)
    except cripto.ErroChaves as e:
        print(e)
        sys.exit(1)


if __name__ == "__main__":
    main()