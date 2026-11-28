from flask import Flask, request, abort, g

app = Flask(__name__)

def _cn(dn: str):
    for parte in dn.split(","):
        if parte.startswith("CN="):
            return parte[3:]
    return None

@app.before_request
def exigir_mtls():
    # toda rota exige que o proxy tenha validado o certificado
    if request.headers.get("X-SSL-Client-Verify") != "SUCCESS":
        abort(403)
    cn = _cn(request.headers.get("X-SSL-Client-DN", ""))
    if not cn:
        abort(403)
    g.usuario = cn

@app.get("/saude")
def saude():
    return {"status": "ok", "usuario": g.usuario}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)