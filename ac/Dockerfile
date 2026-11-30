
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /ac
ENV EMAIL=ac@cerradosaude.lab
COPY openssl/ /ac/openssl/
COPY scripts/ /ac/scripts/
RUN sed -i 's/\r$//' /ac/scripts/*.sh /ac/openssl/*.cnf \
    && chmod +x /ac/scripts/*.sh