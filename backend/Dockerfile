# --- Find Evil clean-room dump binaries (fe-evtx, fe-mft)
FROM rust:1.88-bookworm AS fe-parser-builder
WORKDIR /src
# Manifests first so dependency downloads stay cached when only .rs changes.
COPY experiments/rust-parsers/Cargo.toml experiments/rust-parsers/Cargo.lock experiments/rust-parsers/rust-toolchain.toml ./
COPY experiments/rust-parsers/fe-evtx/Cargo.toml fe-evtx/Cargo.toml
COPY experiments/rust-parsers/fe-mft/Cargo.toml fe-mft/Cargo.toml
COPY experiments/rust-parsers/fe-compare/Cargo.toml fe-compare/Cargo.toml
RUN mkdir -p fe-evtx/src/bin fe-mft/src/bin fe-compare/src \
    && touch fe-evtx/src/lib.rs fe-mft/src/lib.rs fe-compare/src/lib.rs \
    && printf 'fn main() {}\n' > fe-evtx/src/bin/fe-evtx.rs \
    && printf 'fn main() {}\n' > fe-mft/src/bin/fe-mft.rs \
    && cargo fetch --locked
COPY experiments/rust-parsers/ .
RUN cargo build --release --bin fe-evtx --bin fe-mft

# Python deps only (no Rust dump binaries). Used by the final image and by the
# disk-images spike CI to prove libyal bindings import on amd64 and arm64
# without rebuilding the Rust stages under QEMU (#508).
FROM python:3.12-slim-bookworm AS python-runtime-base

ENV PYTHONUNBUFFERED=1
ENV DJANGO_SETTINGS_MODULE=file_processor.settings
# Image installs Find Evil parser binaries at /usr/local/bin/fe-evtx and /usr/local/bin/fe-mft
# (on PATH; override with FE_EVTX_PATH / FE_MFT_PATH).

RUN apt-get update \
    && apt-get install -y --no-install-recommends libmagic1 git build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python deps before parser binaries / app copy so pip layers stay warm across
# Rust or Django source-only changes.
COPY requirements.txt /tmp/requirements.txt
# libscca-python, libesedb-python, and libyal disk-image bindings may build
# native extensions when no wheel matches; needs compiler, then can be removed.
# --uploaded-prior-to=P5D (supply-chain cooldown) requires pip 26.1+
RUN pip install --no-cache-dir --upgrade 'pip>=26.1' \
    && pip install --no-cache-dir --uploaded-prior-to=P5D -r /tmp/requirements.txt \
    && apt-get purge -y build-essential \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

FROM python-runtime-base AS core

COPY --from=fe-parser-builder /src/target/release/fe-evtx /usr/local/bin/fe-evtx
COPY --from=fe-parser-builder /src/target/release/fe-mft /usr/local/bin/fe-mft
RUN chmod 0755 /usr/local/bin/fe-evtx /usr/local/bin/fe-mft

ENV FE_EDITION=core
COPY backend/manage.py backend/docker-entrypoint.sh backend/gunicorn.conf.py /app/
COPY backend/file_processor/ /app/file_processor/
COPY backend/processor/ /app/processor/
COPY backend/memory/ /app/memory/
COPY backend/services/ /app/services/

EXPOSE 8000

# Use sh so bind-mount dev (./backend:/app) works even if docker-entrypoint.sh is not +x on the host
ENTRYPOINT ["/bin/sh", "/app/docker-entrypoint.sh"]
CMD ["gunicorn", "-c", "/app/gunicorn.conf.py", "file_processor.asgi:application"]

FROM core AS enterprise

ENV FE_EDITION=forensics
COPY backend/enterprise/ /app/enterprise/
