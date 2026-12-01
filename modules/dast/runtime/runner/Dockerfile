FROM golang:1.23 AS trace-collector-builder

WORKDIR /src
COPY npm/sandbox/trace-collector ./
RUN go build -o /out/dast-trace-collector .

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    VIRTUAL_ENV=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg git bash sudo \
    docker.io docker-buildx containerd tcpdump iproute2 iptables ipset openssl \
    python3 python3-venv python3-pip python3-dev golang-go \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /usr/share/keyrings/gvisor.gpg \
    && echo "deb [arch=amd64,arm64 signed-by=/usr/share/keyrings/gvisor.gpg] https://storage.googleapis.com/gvisor/releases release main" \
       > /etc/apt/sources.list.d/gvisor.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends runsc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/dast
COPY PyPI/requirements.txt /tmp/requirements.txt
RUN python3 -m venv "$VIRTUAL_ENV" \
    && pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /tmp/requirements.txt

COPY runner/entrypoint.sh /usr/local/bin/dast-runner
COPY --from=trace-collector-builder /out/dast-trace-collector /usr/local/bin/dast-trace-collector
RUN chmod +x /usr/local/bin/dast-runner \
    && mkdir -p /etc/docker

EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/dast-runner"]
