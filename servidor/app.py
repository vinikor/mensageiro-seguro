import json, sqlite3
from flask import Flask, request, abort, g

app = Flask(__name__)
DB = "/dados/servidor.db"


def conexao():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS pacotes (id TEXT PRIMARY KEY, pacote TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS mensagens "
              "(seq INTEGER PRIMARY KEY AUTOINCREMENT, para TEXT NOT NULL, envelope TEXT NOT NULL)")
    return c


def _cn(dn: str):
    for parte in dn.split(","):
        if parte.startswith("CN="):
            return parte[3:]
    return None


@app.before_request
def exigir_mtls():
    if request.headers.get("X-SSL-Client-Verify") != "SUCCESS":
        abort(403)
    cn = _cn(request.headers.get("X-SSL-Client-DN", ""))
    if not cn:
        abort(403)
    g.usuario = cn


@app.get("/saude")
def saude():
    return {"status": "ok", "usuario": g.usuario}


@app.put("/chaves/<usuario>")
def publicar(usuario):
    # Alice não pode publicar em nome de Bruno
    if usuario != g.usuario:
        abort(403)
    pacote = request.get_json(silent=True)
    corpo = pacote.get("corpo") if isinstance(pacote, dict) else None
    if not isinstance(corpo, dict) or corpo.get("id") != usuario:
        abort(400)
    with conexao() as c:
        c.execute("INSERT OR REPLACE INTO pacotes VALUES (?, ?)", (usuario, json.dumps(pacote)))
        c.execute("CREATE TABLE IF NOT EXISTS mensagens "
              "(seq INTEGER PRIMARY KEY AUTOINCREMENT, para TEXT NOT NULL, envelope TEXT NOT NULL)")
    return {"ok": True}

@app.post("/mensagens")
def receber_mensagem():
    env = request.get_json(silent=True)
    cab = env.get("cabecalho") if isinstance(env, dict) else None
    if not isinstance(cab, dict):
        abort(400)
    # o remetente do cabeçalho precisa ser o dono do certificado do mTLS
    if cab.get("de") != g.usuario:
        abort(403)
    para = cab.get("para")
    if not isinstance(para, str):
        abort(400)
    with conexao() as c:
        if not c.execute("SELECT 1 FROM pacotes WHERE id = ?", (para,)).fetchone():
            abort(404)
        c.execute("INSERT INTO mensagens (para, envelope) VALUES (?, ?)", (para, json.dumps(env)))
    return {"ok": True}

@app.get("/mensagens")
def caixa_de_entrada():
    # cada usuário só enxerga os envelopes endereçados a ele
    with conexao() as c:
        linhas = c.execute(
            "SELECT seq, envelope FROM mensagens WHERE para = ? ORDER BY seq",
            (g.usuario,)).fetchall()
    return [{"seq": s, "envelope": json.loads(e)} for s, e in linhas]


@app.delete("/mensagens/<int:seq>")
def confirmar(seq):
    with conexao() as c:
        c.execute("DELETE FROM mensagens WHERE seq = ? AND para = ?", (seq, g.usuario))
    return {"ok": True}

@app.get("/chaves/<usuario>")
def obter(usuario):
    with conexao() as c:
        linha = c.execute("SELECT pacote FROM pacotes WHERE id = ?", (usuario,)).fetchone()
    if not linha:
        abort(404)
    return json.loads(linha[0])


@app.get("/diretorio")
def diretorio():
    with conexao() as c:
        return [r[0] for r in c.execute("SELECT id FROM pacotes ORDER BY id")]


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)