import sys, getpass
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

usuario = sys.argv[1]
senha = getpass.getpass(f"Senha da chave de {usuario}: ").encode()

chave = ec.generate_private_key(ec.SECP256R1())
csr = (
    x509.CertificateSigningRequestBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, usuario)]))
    .sign(chave, hashes.SHA256())
)

with open(f"/dados/{usuario}/cert.key.pem", "wb") as f:
    f.write(chave.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(senha),
    ))
with open(f"/troca/{usuario}.csr", "wb") as f:
    f.write(csr.public_bytes(serialization.Encoding.PEM))
print(f"CSR de {usuario} gerado; chave cifrada guardada em /dados/{usuario}/")