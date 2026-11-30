import os, ssl, tempfile
import requests
from requests.adapters import HTTPAdapter
from cripto import PEM, PKCS8, SEM_SENHA

URL = "https://mensageiro.lab:8443"
RAIZ = "/troca/raiz.pem"   # a única AC em que o cliente confia


class _Adaptador(HTTPAdapter):
    def __init__(self, ctx, **kw):
        self._ctx = ctx
        super().__init__(**kw)

    def init_poolmanager(self, *a, **kw):
        kw["ssl_context"] = self._ctx
        super().init_poolmanager(*a, **kw)


def sessao(cert_pem: bytes, chave_cert) -> requests.Session:
    ctx = ssl.create_default_context(cafile=RAIZ)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # load_cert_chain exige arquivos: grava em diretório temporário e apaga em seguida
    with tempfile.TemporaryDirectory() as d:
        c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        with open(c, "wb") as f:
            f.write(cert_pem)
        with open(k, "wb") as f:
            f.write(chave_cert.private_bytes(PEM, PKCS8, SEM_SENHA))
        ctx.load_cert_chain(c, k)
    s = requests.Session()
    s.verify = RAIZ
    s.mount("https://", _Adaptador(ctx))
    return s