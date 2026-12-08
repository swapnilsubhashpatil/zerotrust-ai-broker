# ZeroTrust AI Broker, the judging container (SPEC section 10, D-20; sandbox docs/broker-contract.md section 8).
# Built from the sandbox's Dockerfile.broker pattern, with our package and policy baked in. How to run it, the
# variables it reads and where the audit log goes: README.md, "Container (judging)". Nothing is downloaded at run
# time. Tested offline with scripts/container_test.sh.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1

# Dependencies first (the sandbox kit is a path dependency), so code changes do not reinstall them.
COPY pyproject.toml uv.lock README.md ./
COPY sandbox/sentinel-sandbox ./sandbox/sentinel-sandbox
RUN uv sync --frozen --no-dev --no-install-project

# The injection classifier's weights (Wolf Defender Jev, MIT, ~139 MB), fetched here at a pinned revision so the
# running container needs no internet (SPEC 4.6). huggingface-hub is used for this step only, not installed.
COPY scripts/fetch_models.py ./scripts/
RUN uv run --no-project --with huggingface-hub==2.6.0 python scripts/fetch_models.py --dest /app/models

COPY broker ./broker
COPY policies ./policies
RUN uv sync --frozen --no-dev

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    POLICY_PATH=/app/policies/policy.yaml \
    AUDIT_DIR=/data/audit
VOLUME /data/audit
EXPOSE 8200
CMD ["uv", "run", "--no-sync", "sentinel", "broker", "--module", "zt_broker.hooks"]
