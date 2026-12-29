# Pinned to an exact image. Dependabot proposes the new digest when the image gets security fixes.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir ".[ws,sign]" && useradd -m fatemap
USER fatemap
WORKDIR /work
ENTRYPOINT ["fatemap"]
CMD ["--help"]
# docker run --rm -v "$PWD:/work" -e HELIUS_URL fatemap probe --config endpoints.yaml
