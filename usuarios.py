"""Cria usuarios. A senha nunca e gravada: apenas salt + hash scrypt (RA1/RA2)."""
import getpass, hashlib, json, os, sys

BANCO = "dados/usuarios.json"
PAPEIS = ("medico", "recepcao")


def gerar_hash(senha, salt):
    return hashlib.scrypt(senha.encode(), salt=salt, n=2**14, r=8, p=1).hex()


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in PAPEIS:
        sys.exit("uso: python usuarios.py NOME medico|recepcao")
    senha = getpass.getpass("Senha (min. 8): ")
    if len(senha) < 8:
        sys.exit("senha curta")
    os.makedirs("dados", exist_ok=True)
    banco = json.load(open(BANCO)) if os.path.exists(BANCO) else {}
    salt = os.urandom(16)  # salt aleatorio: senhas iguais geram hashes diferentes
    banco[sys.argv[1]] = {"salt": salt.hex(), "hash": gerar_hash(senha, salt), "papel": sys.argv[2]}
    with open(BANCO, "w") as f:
        json.dump(banco, f, indent=2)
    print("usuario criado")
