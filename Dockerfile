FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd -m fatemap
USER fatemap
WORKDIR /work
ENTRYPOINT ["fatemap"]
CMD ["--help"]
# docker run --rm -v "$PWD:/work" -e HELIUS_URL fatemap probe --config endpoints.yaml
