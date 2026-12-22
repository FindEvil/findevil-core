FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# unicorn (via speakeasy-emulator) builds from source when no wheel matches;
# needs make + headers in addition to gcc/libcap.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    make \
    python3-dev \
    libcap-dev \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 sandboxuser
WORKDIR /app

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir \
    speakeasy-emulator \
    pefile

COPY app.py .

USER sandboxuser
EXPOSE 8080
CMD ["python", "app.py"]
