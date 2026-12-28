# Pinned to an exact image. Dependabot proposes the new digest when the image gets security fixes.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir ".[ws,sign]" && useradd -m fatemap
USER fatemap
WORKDIR /work
ENTRYPOINT ["fatemap"]
CMD ["--help"]
# docker run --rm -v "$PWD:/work" -e HELIUS_URL fatemap probe --config endpoints.yaml
