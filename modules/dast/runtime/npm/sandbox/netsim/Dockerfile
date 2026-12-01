FROM python:3.12-alpine
# openssl CLI: netsim.py shells out to it to mint a per-SNI-hostname leaf
# cert on the fly, signed by our CA (cert.pem/key.pem below).
RUN apk add --no-cache openssl
# From npm/: docker build -f sandbox/netsim/Dockerfile ..
# Repo-root context includes the shared certificate issuer.
COPY dast_common /dast_common
COPY npm/sandbox/netsim/netsim.py /netsim.py
COPY npm/sandbox/netsim-ca.pem /cert.pem
COPY npm/sandbox/netsim-ca-key.pem /key.pem
ENTRYPOINT ["python3", "/netsim.py"]

# Lets hyena_dast.npm_adapter prune this runtime's dangling images, and only
# those, before retrying a run that failed on a full disk.
# Last on purpose: a label above a RUN changes that layer's cache key, and the
# offline rebuild on the DAST VM (DAST_BUILD_PULL=0) can only reuse cached layers.
LABEL dast.runtime="npm"
