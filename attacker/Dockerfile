# Attacker / device-agent toolbox: lives on the corporate LAN like a
# compromised VPN client, and also runs the legitimate device agent for the
# ZTNA happy path.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap netcat-openbsd curl oathtool ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir requests==2.32.3

WORKDIR /app
COPY attacker/device_agent.py /app/device_agent.py
COPY attacker/attack_legacy.sh /app/attack_legacy.sh
COPY attacker/attack_ztna.sh /app/attack_ztna.sh
RUN chmod +x /app/*.sh
CMD ["sleep", "infinity"]
