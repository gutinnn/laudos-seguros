FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl iptables tcpdump iproute2
WORKDIR /app
COPY *.py ./
