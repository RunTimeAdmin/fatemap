FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd -m sfm
USER sfm
WORKDIR /work
ENTRYPOINT ["sfm"]
CMD ["--help"]
# docker run --rm -v "$PWD:/work" -e HELIUS_URL sfm probe --config endpoints.yaml
