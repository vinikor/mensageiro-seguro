import base64, copy, datetime, json, sqlite3
import requests
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import cripto, rede
import mensageiro as m

DB = "/servidor/servidor.db"      # volume do servidor (simula servidor invadido)
_cache = {}


def resultado(nome, bloqueado, motivo):
    estado = "BLOQUEADO" if bloqueado else "NÃO BLOQUEADO (FALHA!)"
    print(f"[ataque {nome}] {estado} — {motivo}")


def _db():
    return sqlite3.connect(DB)


def _ctx(usuario):
    """Abre as chaves e a sessão mTLS de um usuário (pede a senha uma vez)."""
    if usuario not in _cache:
        ch, _, s = m._abrir(usuario)
        _cache[usuario] = (ch, s)
    return _cache[usuario]


def _ultimo_envelope(para="bruno"):
    with _db() as c:
        linha = c.execute("SELECT envelope FROM mensagens WHERE para = ? "
                          "ORDER BY seq DESC LIMIT 1", (para,)).fetchone()
    if not linha:
        raise SystemExit("Não há envelopes para bruno no servidor. Envie uma mensagem "
                         "(enviar alice bruno \"texto\") SEM receber, e tente de novo.")
    return json.loads(linha[0])


def _tenta(usuario, env, vistos):
    """Roda as 6 verificações do destinatário. Retorna (aceito, texto ou motivo)."""
    ch, s = _ctx(usuario)
    try:
        _, texto = m.processar(usuario, env, ch, s, vistos)
        return True, texto
    except (cripto.ErroEnvelope, cripto.ErroPacote) as e:
        return False, str(e)
    except Exception as e:
        return False, f"envelope malformado ({e!r})"


def _nome(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


# ---------------- cenários ----------------

def sem_certificado():
    try:
        r = requests.get(f"{rede.URL}/saude", verify=rede.RAIZ)
        resultado("sem-certificado", r.status_code == 400,
                  f"proxy respondeu HTTP {r.status_code} (exige certificado de cliente)")
    except (requests.exceptions.RequestException, OSError):
        resultado("sem-certificado", True, "conexão recusada pelo proxy")


def ac_falsa():
    agora = datetime.datetime.now(datetime.timezone.utc)
    ini, fim = agora - datetime.timedelta(minutes=1), agora + datetime.timedelta(days=1)
    ca_k = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(_nome("AC Falsa")).issuer_name(_nome("AC Falsa"))
          .public_key(ca_k.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(ini).not_valid_after(fim)
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_k, hashes.SHA256()))
    k = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_nome("alice")).issuer_name(ca.subject)
            .public_key(k.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(ini).not_valid_after(fim)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_k, hashes.SHA256()))
    try:
        s = rede.sessao(cert.public_bytes(cripto.PEM), k)
        r = s.get(f"{rede.URL}/saude")
        resultado("ac-falsa", r.status_code == 400,
                  f"certificado 'alice' de outra AC: proxy respondeu HTTP {r.status_code}")
    except (requests.exceptions.RequestException, OSError):
        resultado("ac-falsa", True, "conexão recusada pelo proxy (AC desconhecida)")


def publicar_como_bruno():
    ch, s = _ctx("eva")
    cert_pem = open("/troca/eva.crt.pem", "rb").read()
    pacote = cripto.montar_pacote("bruno", ch, cert_pem)
    r = s.put(f"{rede.URL}/chaves/bruno", json=pacote)
    resultado("publicar-como-bruno", r.status_code == 403,
              f"servidor respondeu HTTP {r.status_code} (nome do certificado ≠ identificador)")


def ler_servidor():
    ch, _ = _ctx("eva")
    with _db() as c:
        linhas = c.execute("SELECT seq, envelope FROM mensagens").fetchall()
    legivel = False
    lidos = 0
    for seq, e in linhas:
        env = json.loads(e)
        cab = env["cabecalho"]
        print(f"  envelope {seq}: de={cab['de']} para={cab['para']} cifrado={env['cifrado'][:32]}...")
        if cab["para"] == "eva":
            continue
        lidos += 1
        try:
            cripto.decifrar_mensagem(env, ch["x"])
            legivel = True
        except cripto.ErroEnvelope:
            pass
    resultado("ler-servidor", lidos > 0 and not legivel,
              f"{lidos} envelope(s) de outros lidos: só metadados visíveis, a chave de Eva não decifra")


def adulterar():
    env = _ultimo_envelope()
    a = copy.deepcopy(env)
    b = bytearray(base64.b64decode(a["cifrado"]))
    b[0] ^= 1
    a["cifrado"] = base64.b64encode(bytes(b)).decode()
    ok, msg = _tenta("bruno", a, set())
    resultado("adulterar (texto cifrado)", not ok, msg)

    c = copy.deepcopy(env)
    c["cabecalho"]["momento"] += 1
    ok, msg = _tenta("bruno", c, set())
    resultado("adulterar (cabeçalho)", not ok, msg)


def redirecionar():
    env = copy.deepcopy(_ultimo_envelope())
    env["cabecalho"]["para"] = "eva"
    ok, msg = _tenta("eva", env, set())
    resultado("redirecionar (Eva tenta abrir)", not ok, msg)
    ok, msg = _tenta("bruno", env, set())
    resultado("redirecionar (Bruno recebe)", not ok, msg)
    _, s = _ctx("eva")
    r = s.post(f"{rede.URL}/mensagens", json=env)
    resultado("redirecionar (envio pela API)", r.status_code == 403,
              f"servidor respondeu HTTP {r.status_code} (remetente ≠ certificado)")


def repetir():
    env = _ultimo_envelope()
    vistos = set()
    ok, msg = _tenta("bruno", env, vistos)
    print(f"  1ª entrega a Bruno: {'aceita' if ok else 'recusada: ' + msg}")
    # Eva, com acesso ao volume do servidor, reinsere o mesmo envelope
    with _db() as c:
        c.execute("INSERT INTO mensagens (para, envelope) VALUES (?, ?)", ("bruno", json.dumps(env)))
        seq = c.execute("SELECT max(seq) FROM mensagens").fetchone()[0]
    ok, msg = _tenta("bruno", env, vistos)
    resultado("repetir", not ok, msg)
    with _db() as c:                       # limpa a cópia inserida
        c.execute("DELETE FROM mensagens WHERE seq = ?", (seq,))


def falsificar():
    ch_eva, s = _ctx("eva")
    pub = cripto.validar_pacote(s.get(f"{rede.URL}/chaves/bruno").json(), "bruno")
    env = cripto.cifrar_mensagem("alice", "bruno", "Resultado: negativo (FALSO)",
                                 pub["x_pub"], ch_eva["ed"])     # assinada com a chave de Eva
    r = s.post(f"{rede.URL}/mensagens", json=env)
    resultado("falsificar (envio pela API)", r.status_code == 403,
              f"servidor respondeu HTTP {r.status_code} (remetente ≠ certificado)")
    ok, msg = _tenta("bruno", env, set())      # servidor comprometido: entrega direto
    resultado("falsificar (servidor comprometido)", not ok, msg)


def trocar_chave():
    ch_eva, s = _ctx("eva")
    cert_eva = open("/troca/eva.crt.pem", "rb").read()
    with _db() as c:
        original = c.execute("SELECT pacote FROM pacotes WHERE id = 'bruno'").fetchone()[0]
    falso = cripto.montar_pacote("bruno", ch_eva, cert_eva)
    try:
        with _db() as c:
            c.execute("UPDATE pacotes SET pacote = ? WHERE id = 'bruno'", (json.dumps(falso),))
        pacote = s.get(f"{rede.URL}/chaves/bruno").json()      # o que Alice baixaria
        try:
            cripto.validar_pacote(pacote, "bruno")
            resultado("trocar-chave (validação)", False, "pacote falso aceito")
        except cripto.ErroPacote as e:
            resultado("trocar-chave (validação)", True, f"pacote recusado: {e}")
        # segunda camada: a fixação de chave (mesmo que a validação passasse)
        pinadas = m._ler_json("/dados/alice/fixadas.json", {})
        impr_falsa = cripto.impressao({"ed_pub": cripto.unb64(falso["corpo"]["ed_pub"]),
                                       "x_pub": cripto.unb64(falso["corpo"]["x_pub"])})
        if "bruno" in pinadas:
            resultado("trocar-chave (fixação)", pinadas["bruno"] != impr_falsa,
                      "ALERTA: impressão digital difere da fixada pela Alice")
        else:
            print("  (Alice ainda não fixou a chave de bruno; envie uma mensagem antes)")
    finally:
        with _db() as c:
            c.execute("UPDATE pacotes SET pacote = ? WHERE id = 'bruno'", (original,))
        print("  (pacote original de bruno restaurado no servidor)")


def revogado():
    try:
        _, s = _ctx("eva")
        r = s.get(f"{rede.URL}/saude")
        resultado("revogado", r.status_code == 400,
                  f"proxy respondeu HTTP {r.status_code}"
                  + ("" if r.status_code == 400 else " (o certificado de Eva já foi revogado e o proxy recarregado?)"))
    except (requests.exceptions.RequestException, OSError):
        resultado("revogado", True, "conexão recusada pelo proxy (certificado na LCR)")


CENARIOS = {
    "sem-certificado": sem_certificado, "ac-falsa": ac_falsa,
    "publicar-como-bruno": publicar_como_bruno, "ler-servidor": ler_servidor,
    "adulterar": adulterar, "redirecionar": redirecionar, "repetir": repetir,
    "falsificar": falsificar, "trocar-chave": trocar_chave, "revogado": revogado,
}


def executar(cenario):
    if cenario == "todos":      # todos, menos 'revogado' (exige a revogação antes)
        for nome, fn in CENARIOS.items():
            if nome != "revogado":
                fn()
    elif cenario in CENARIOS:
        CENARIOS[cenario]()
    else:
        print("Cenários:", ", ".join(CENARIOS), "| todos")