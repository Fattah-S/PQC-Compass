FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 pqc
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY pqc_compass ./pqc_compass
RUN pip install --no-cache-dir '.[web,scan]'

USER pqc
ENV PQC_COMPASS_DATA=/data
VOLUME ["/data"]
EXPOSE 8080
# Binds all interfaces inside the container; publish it on localhost or behind your SSO/reverse proxy.
CMD ["pqc-compass", "serve", "--host", "0.0.0.0", "--port", "8080", "--data", "/data"]
