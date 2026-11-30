import os, json, base64, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hashlib, time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.verification import PolicyBuilder, Store

VERSAO = b"\x01"
PEM, PKCS8, SEM_SENHA = (serialization.Encoding.PEM,
                         serialization.PrivateFormat.PKCS8,
                         serialization.NoEncryption())
RAW = serialization.Encoding.Raw
RAW_PRIV = serialization.PrivateFormat.Raw
RAW_PUB = serialization.PublicFormat.Raw


class ErroChaves(Exception):
    pass


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


def canonico(obj) -> bytes:
    """Serialização determinística, para assinar e verificar o mesmo texto."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# ---------- chaves em repouso ----------

def _derivar(senha: str, sal: bytes) -> bytes:
    return Scrypt(salt=sal, length=32, n=2**15, r=8, p=1).derive(senha.encode())


def gerar_chaves() -> dict:
    return {
        "cert": ec.generate_private_key(ec.SECP256R1()),   # mTLS
        "ed": ed25519.Ed25519PrivateKey.generate(),        # assinatura
        "x": x25519.X25519PrivateKey.generate(),           # troca de chaves
    }


def salvar_chaves(caminho: str, usuario: str, senha: str, ch: dict) -> None:
    plano = json.dumps({
        "cert": b64(ch["cert"].private_bytes(PEM, PKCS8, SEM_SENHA)),
        "ed": b64(ch["ed"].private_bytes(RAW, RAW_PRIV, SEM_SENHA)),
        "x": b64(ch["x"].private_bytes(RAW, RAW_PRIV, SEM_SENHA)),
    }).encode()
    sal, nonce = os.urandom(16), os.urandom(12)
    cifrado = AESGCM(_derivar(senha, sal)).encrypt(nonce, plano, usuario.encode())
    with open(caminho, "wb") as f:
        f.write(VERSAO + sal + nonce + cifrado)
    os.chmod(caminho, 0o600)


def carregar_chaves(caminho: str, usuario: str, senha: str) -> dict:
    try:
        dados = open(caminho, "rb").read()
        if dados[:1] != VERSAO:
            raise ValueError
        sal, nonce, cifrado = dados[1:17], dados[17:29], dados[29:]
        plano = AESGCM(_derivar(senha, sal)).decrypt(nonce, cifrado, usuario.encode())
        j = json.loads(plano)
        return {
            "cert": serialization.load_pem_private_key(unb64(j["cert"]), None),
            "ed": ed25519.Ed25519PrivateKey.from_private_bytes(unb64(j["ed"])),
            "x": x25519.X25519PrivateKey.from_private_bytes(unb64(j["x"])),
        }
    except Exception:
        # mensagem única: não revela se o arquivo existe nem o que falhou
        raise ErroChaves("Não foi possível abrir as chaves: senha incorreta ou arquivo inválido.")


# ---------- CSR e pacote de chaves públicas ----------

def criar_csr(chave_cert, usuario: str) -> bytes:
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, usuario)]))
           .sign(chave_cert, hashes.SHA256()))
    return csr.public_bytes(PEM)


def montar_pacote(usuario: str, ch: dict, cert_pem: bytes) -> dict:
    ed_pub = ch["ed"].public_key().public_bytes(RAW, RAW_PUB)
    x_pub = ch["x"].public_key().public_bytes(RAW, RAW_PUB)
    corpo = {
        "id": usuario,
        "ed_pub": b64(ed_pub),
        "x_pub": b64(x_pub),
        "cert": cert_pem.decode(),
        "publicado_em": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        # vínculo: a chave do CERTIFICADO assina a chave Ed25519
        "vinculo": b64(ch["cert"].sign(
            b"mensageiro-v1|vinculo|" + usuario.encode() + b"|" + ed_pub,
            ec.ECDSA(hashes.SHA256()))),
    }
    # o pacote inteiro é assinado com a própria chave Ed25519
    return {"corpo": corpo, "assinatura": b64(ch["ed"].sign(canonico(corpo)))}


# ---------- validação do pacote do destinatário ----------

class ErroPacote(Exception):
    pass


def _agora():
    return datetime.datetime.now(datetime.timezone.utc)

def _carregar_lcrs(caminho: str):
    # o arquivo tem várias LCRs em PEM; a 43.x só lê uma por vez
    marca = b"-----END X509 CRL-----"
    texto = open(caminho, "rb").read()
    blocos = [b + marca + b"\n" for b in texto.split(marca) if b.strip()]
    return [x509.load_pem_x509_crl(b) for b in blocos]

def _checar_lcr(leaf, inter, raiz, crls):
    # o certificado do usuário é conferido na LCR da intermediária,
    # e a intermediária na LCR da raiz
    for cert, emissor in ((leaf, inter), (inter, raiz)):
        crl = next((c for c in crls if c.issuer == emissor.subject), None)
        if crl is None:
            raise ErroPacote("LCR do emissor ausente")
        if not crl.is_signature_valid(emissor.public_key()):
            raise ErroPacote("LCR com assinatura inválida")
        if crl.next_update_utc < _agora():
            raise ErroPacote("LCR vencida")
        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            raise ErroPacote("certificado revogado")


def validar_pacote(pacote: dict, esperado: str, pki: str = "/troca") -> dict:
    """Valida o pacote SEM confiar no servidor. Qualquer falha levanta ErroPacote."""
    try:
        corpo, assinatura = pacote["corpo"], unb64(pacote["assinatura"])
        if corpo["id"] != esperado:
            raise ErroPacote("identificador do pacote não confere")

        certs = x509.load_pem_x509_certificates(open(f"{pki}/cadeia.pem", "rb").read())
        inter, raiz = certs[0], certs[1]
        leaf = x509.load_pem_x509_certificate(corpo["cert"].encode())

        # 1) cadeia até a raiz do projeto, validade e uso do certificado (clientAuth)
        PolicyBuilder().store(Store([raiz])).build_client_verifier().verify(leaf, [inter])

        # 2) revogação
        crls = _carregar_lcrs(f"{pki}/lcr.pem")
        _checar_lcr(leaf, inter, raiz, crls)

        # 3) o nome do certificado é o do pacote
        cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        if cn != esperado:
            raise ErroPacote("nome do certificado não confere")

        # 4) a chave do certificado assinou a chave Ed25519 (vínculo)
        ed_pub = unb64(corpo["ed_pub"])
        leaf.public_key().verify(
            unb64(corpo["vinculo"]),
            b"mensageiro-v1|vinculo|" + esperado.encode() + b"|" + ed_pub,
            ec.ECDSA(hashes.SHA256()))

        # 5) o pacote inteiro foi assinado pela chave Ed25519
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(assinatura, canonico(corpo))

        return {"ed_pub": ed_pub, "x_pub": unb64(corpo["x_pub"])}
    except ErroPacote:
        raise
    except InvalidSignature:
        raise ErroPacote("assinatura inválida")
    except Exception as e:
        raise ErroPacote(f"pacote inválido: {e}")


def impressao(pub: dict) -> str:
    return hashlib.sha256(pub["ed_pub"] + pub["x_pub"]).hexdigest()


# ---------- envelope ----------

def _dados_assinados(aad: bytes, nonce: bytes, cifrado: bytes) -> bytes:
    # o prefixo de tamanho evita ambiguidade sobre onde termina o cabeçalho
    return b"mensageiro-v1|envelope|" + len(aad).to_bytes(4, "big") + aad + nonce + cifrado


def cifrar_mensagem(de: str, para: str, texto: str, x_pub_dest: bytes, ed_priv) -> dict:
    efemera = x25519.X25519PrivateKey.generate()                       # chave nova por mensagem
    segredo = efemera.exchange(x25519.X25519PublicKey.from_public_bytes(x_pub_dest))
    sal = os.urandom(16)
    chave = HKDF(algorithm=hashes.SHA256(), length=32, salt=sal,
                 info=f"mensageiro-v1|{de}|{para}".encode()).derive(segredo)

    cabecalho = {
        "versao": 1, "de": de, "para": para,
        "id": b64(os.urandom(16)),
        "momento": int(time.time()),
        "efemera_pub": b64(efemera.public_key().public_bytes(RAW, RAW_PUB)),
        "sal": b64(sal),
    }
    aad = canonico(cabecalho)
    nonce = os.urandom(12)
    cifrado = AESGCM(chave).encrypt(nonce, texto.encode(), aad)       # cabeçalho como AAD
    assinatura = ed_priv.sign(_dados_assinados(aad, nonce, cifrado))  # assina o cifrado

    del chave, segredo, efemera
    return {"cabecalho": cabecalho, "nonce": b64(nonce),
            "cifrado": b64(cifrado), "assinatura": b64(assinatura)}
    
    
    # ---------- recebimento ----------

JANELA_FUTURO = 5 * 60            # 5 minutos
JANELA_PASSADO = 7 * 24 * 3600    # 7 dias


class ErroEnvelope(Exception):
    pass


def conferir_assinatura(env: dict, ed_pub: bytes) -> None:
    cab = env["cabecalho"]
    dados = _dados_assinados(canonico(cab), unb64(env["nonce"]), unb64(env["cifrado"]))
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(unb64(env["assinatura"]), dados)
    except InvalidSignature:
        raise ErroEnvelope("assinatura inválida")


def conferir_tempo(cab: dict) -> None:
    agora, m = int(time.time()), cab["momento"]
    if not isinstance(m, int):
        raise ErroEnvelope("carimbo de tempo inválido")
    if m > agora + JANELA_FUTURO:
        raise ErroEnvelope("carimbo de tempo no futuro")
    if m < agora - JANELA_PASSADO:
        raise ErroEnvelope("mensagem antiga demais")


def decifrar_mensagem(env: dict, x_priv) -> str:
    cab = env["cabecalho"]
    segredo = x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(unb64(cab["efemera_pub"])))
    chave = HKDF(algorithm=hashes.SHA256(), length=32, salt=unb64(cab["sal"]),
                 info=f"mensageiro-v1|{cab['de']}|{cab['para']}".encode()).derive(segredo)
    try:
        texto = AESGCM(chave).decrypt(unb64(env["nonce"]), unb64(env["cifrado"]), canonico(cab))
    except Exception:
        raise ErroEnvelope("falha na decifragem (cabeçalho ou conteúdo alterado)")
    finally:
        del chave, segredo        # a chave derivada não fica na memória
    return texto.decode()