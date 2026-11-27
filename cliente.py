"""Cliente: python cliente.py USUARIO enviar|baixar ARQUIVO"""
import getpass, hashlib, os, socket, ssl, sys
from comum import MAX_ARQUIVO, enviar, receber_cabecalho, receber_corpo


def main():
    if len(sys.argv) != 4 or sys.argv[2] not in ("enviar", "baixar"):
        sys.exit(__doc__)
    usuario, acao, caminho = sys.argv[1:]
    pedido = {"usuario": usuario, "acao": acao, "nome": os.path.basename(caminho)}
    corpo = b""
    if acao == "enviar":
        with open(caminho, "rb") as f:
            corpo = f.read()
        if len(corpo) > MAX_ARQUIVO:
            sys.exit("arquivo maior que 5 MB")
        pedido.update(tamanho=len(corpo), sha256=hashlib.sha256(corpo).hexdigest())
    pedido["senha"] = getpass.getpass("Senha: ")
    host = os.environ.get("HOST", "localhost")
    # confia somente no nosso certificado e confere o nome do servidor
    tls = ssl.create_default_context(cafile="certs/servidor.crt")
    with socket.create_connection((host, 8443), timeout=10) as bruto:
        with tls.wrap_socket(bruto, server_hostname=host) as s, s.makefile("rwb") as arq:
            enviar(arq, pedido, corpo)
            resp = receber_cabecalho(arq)
            if resp["ok"] and acao == "baixar":
                dados = receber_corpo(arq, resp["tamanho"])
                if hashlib.sha256(dados).hexdigest() != resp["sha256"]:
                    sys.exit("integridade violada")
                with open("baixado_" + pedido["nome"], "wb") as f:
                    f.write(dados)
                resp["msg"] = "arquivo salvo, SHA-256 conferido"
            print(resp["msg"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as erro:
        sys.exit(f"erro: {erro}")
