"""Protocolo: cabecalho JSON em uma linha, seguido (opcionalmente) dos bytes do arquivo."""
import json

MAX_ARQUIVO = 5 * 1024 * 1024  # limite de 5 MB evita esgotar memoria


def enviar(arq, cabecalho, corpo=b""):
    arq.write(json.dumps(cabecalho).encode() + b"\n" + corpo)
    arq.flush()


def receber_cabecalho(arq):
    linha = arq.readline(4096)
    if not linha.endswith(b"\n"):
        raise ValueError("cabecalho ausente ou grande demais")
    dados = json.loads(linha)
    if not isinstance(dados, dict):
        raise ValueError("cabecalho invalido")
    return dados


def receber_corpo(arq, tamanho):
    if type(tamanho) is not int or not 0 <= tamanho <= MAX_ARQUIVO:
        raise ValueError("tamanho invalido")
    corpo = arq.read(tamanho)
    if len(corpo) != tamanho:
        raise ValueError("arquivo incompleto")
    return corpo
