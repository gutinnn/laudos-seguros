"""Servidor TLS de laudos: autenticacao, RBAC, integridade e bloqueio de IP."""
import hashlib, hmac, json, logging, os, re, socketserver, ssl, threading, time
from comum import enviar, receber_cabecalho, receber_corpo
from usuarios import BANCO, gerar_hash

PERMISSOES = {"medico": {"enviar", "baixar"}, "recepcao": {"baixar"}}  # minimo privilegio
MAX_FALHAS, BLOQUEIO_S = 3, 60
NOME_OK = re.compile(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9]+)?")  # impede ../ (path traversal)
falhas, trava = {}, threading.Lock()  # ip -> (quantidade, instante da ultima)


def bloqueado(ip):
    with trava:
        qtd, quando = falhas.get(ip, (0, 0))
        if qtd and time.time() - quando > BLOQUEIO_S:
            falhas.pop(ip)
            return False
        return qtd >= MAX_FALHAS


def registrar_falha(ip):
    with trava:
        qtd = falhas.get(ip, (0, 0))[0] + 1
        falhas[ip] = (qtd, time.time())
    if qtd >= MAX_FALHAS:
        logging.warning("INTRUSAO forca bruta: ip=%s bloqueado por %ss", ip, BLOQUEIO_S)


def autenticar(usuario, senha):
    with open(BANCO) as f:
        reg = json.load(f).get(usuario)
    salt = bytes.fromhex(reg["salt"]) if reg else bytes(16)
    calculado = gerar_hash(senha, salt)  # calcula sempre, para nao revelar se o usuario existe
    if reg and hmac.compare_digest(calculado, reg["hash"]):
        return reg["papel"]
    return None


class Atendimento(socketserver.BaseRequestHandler):
    def handle(self):
        ip = self.client_address[0]
        try:
            self.request.settimeout(10)
            with self.server.tls.wrap_socket(self.request, server_side=True) as s, s.makefile("rwb") as arq:
                self.processar(arq, ip)
        except (OSError, ValueError, KeyError) as erro:
            logging.error("falha na conexao ip=%s: %s", ip, erro)

    def processar(self, arq, ip):
        pedido = receber_cabecalho(arq)
        if bloqueado(ip):
            logging.warning("recusado ip bloqueado=%s", ip)
            return enviar(arq, {"ok": False, "msg": "IP bloqueado"})
        usuario, acao, nome = (str(pedido.get(k, "")) for k in ("usuario", "acao", "nome"))
        papel = autenticar(usuario, str(pedido.get("senha", "")))
        if not papel:
            logging.warning("login negado usuario=%r ip=%s", usuario, ip)
            registrar_falha(ip)
            return enviar(arq, {"ok": False, "msg": "credenciais invalidas"})
        with trava:
            falhas.pop(ip, None)
        if acao not in PERMISSOES[papel]:
            logging.warning("acesso negado usuario=%r papel=%s acao=%r", usuario, papel, acao)
            return enviar(arq, {"ok": False, "msg": "acesso negado"})
        if not NOME_OK.fullmatch(nome):
            logging.warning("nome invalido=%r ip=%s", nome, ip)
            return enviar(arq, {"ok": False, "msg": "nome invalido"})
        caminho = os.path.join("dados", "arquivos", nome)
        if acao == "enviar":
            corpo = receber_corpo(arq, pedido.get("tamanho"))
            if hashlib.sha256(corpo).hexdigest() != pedido.get("sha256"):
                logging.warning("integridade violada arquivo=%s", nome)
                return enviar(arq, {"ok": False, "msg": "hash nao confere"})
            with open(caminho, "wb") as f:
                f.write(corpo)
            enviar(arq, {"ok": True, "msg": "arquivo recebido"})
        else:
            if not os.path.isfile(caminho):
                return enviar(arq, {"ok": False, "msg": "arquivo inexistente"})
            with open(caminho, "rb") as f:
                corpo = f.read()
            enviar(arq, {"ok": True, "tamanho": len(corpo), "sha256": hashlib.sha256(corpo).hexdigest()}, corpo)
        logging.info("ok usuario=%r acao=%s arquivo=%s ip=%s", usuario, acao, nome, ip)


class Servidor(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    os.makedirs("dados/arquivos", exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler("dados/seguranca.log")])
    with Servidor(("0.0.0.0", 8443), Atendimento) as srv:
        srv.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        srv.tls.load_cert_chain("certs/servidor.crt", "certs/servidor.key")
        logging.info("servidor TLS na porta 8443")
        srv.serve_forever()
