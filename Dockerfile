FROM alpine:3.21

ARG MIHOMO_VERSION=v1.19.36
ARG CADDY_VERSION=2.11.9
ARG TARGETARCH=amd64

# Altare US residential node, based on the DockerFleet jiakuanyun Pool A build
# (volunteer VPN Gate residential exits), single container:
# mihomo (userspace OpenVPN exits + VLESS+WS inbounds) + Caddy (plain HTTP on $PORT)
# + manager.py (discovery, verification, subscriptions). Pool B is disabled.
# Also serves /ws/sg: Singapore residential exit through the VPN Gate volunteer
# SSTP relay 118.200.133.91 (userspace SSTP/PPP, no TUN/root), fail closed.
RUN apk add --no-cache ca-certificates curl gzip tar python3 tzdata openssl \
 && mkdir -p /app \
 && curl -fsSL -o /tmp/mihomo.gz "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/mihomo-linux-${TARGETARCH}-${MIHOMO_VERSION}.gz" \
 && gunzip -c /tmp/mihomo.gz > /app/mihomo \
 && curl -fsSL -o /tmp/caddy.tgz "https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_${TARGETARCH}.tar.gz" \
 && tar -xzf /tmp/caddy.tgz -C /app caddy \
 && rm -f /tmp/mihomo.gz /tmp/caddy.tgz \
 && chmod 755 /app/mihomo /app/caddy \
 && /app/mihomo -v && /app/caddy version && python3 --version

WORKDIR /app
COPY manager.py Caddyfile start.sh sg_gateway.py probe_vpngate_sstp.py /app/
RUN chmod 755 /app/start.sh && sed -i 's/\r$//' /app/start.sh /app/Caddyfile \
 && python3 -m py_compile /app/manager.py /app/sg_gateway.py /app/probe_vpngate_sstp.py

ENV PORT=8080 \
    DATA_DIR=/tmp/jiakuanyun \
    MIHOMO_BIN=/app/mihomo \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai
EXPOSE 8080
CMD ["/app/start.sh"]
