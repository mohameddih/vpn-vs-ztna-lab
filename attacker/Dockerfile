# Remote user / attacker toolbox. Starts on the "internet" network and can
# join the company LAN only through the WireGuard VPN. Also runs the device
# agent for the Zero Trust side.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap netcat-openbsd curl oathtool ca-certificates \
       wireguard-tools iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir requests==2.32.3

WORKDIR /app
COPY attacker/device_agent.py /app/device_agent.py
COPY attacker/attack_legacy.sh /app/attack_legacy.sh
COPY attacker/attack_ztna.sh /app/attack_ztna.sh
RUN chmod +x /app/*.sh
CMD ["sleep", "infinity"]
