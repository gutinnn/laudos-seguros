# Transferencia segura de laudos

Dois conteineres: servidor (172.28.0.10:8443) e cliente (172.28.0.20).

## Executar
    docker compose up -d --build servidor
    docker compose up -d --build cliente
    docker compose exec servidor python usuarios.py ana medico
    docker compose exec servidor python usuarios.py bia recepcao
    docker compose exec cliente sh
    echo "laudo ficticio" > laudo.txt
    python cliente.py ana enviar laudo.txt
    python cliente.py bia baixar laudo.txt

## Testes
| ID | Procedimento | Esperado |
|----|--------------|----------|
| T01 | bia tenta enviar | acesso negado |
| T02 | 3 senhas erradas e depois a correta | IP bloqueado por 60 s |
| T03 | captura com tcpdump | conteudo ilegivel |
| T04 | ana envia e bia baixa | SHA-256 conferido |

## Monitorar
    docker compose logs -f servidor
    docker compose exec servidor iptables -L -n -v
    docker compose exec servidor ss -tlnp
    docker compose exec servidor tcpdump -i eth0 -w dados/captura.pcap port 8443
