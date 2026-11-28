import os, json, base64, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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