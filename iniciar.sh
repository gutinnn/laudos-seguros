#!/bin/sh
set -e
[ -f certs/servidor.crt ] || openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout certs/servidor.key -out certs/servidor.crt -subj "/CN=servidor" \
  -addext "subjectAltName=DNS:servidor,DNS:localhost"
# firewall: nega entrada, exceto loopback, respostas e a porta 8443
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 8443 -j ACCEPT
exec python servidor.py
