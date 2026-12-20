FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir uv
COPY pyproject.toml .
RUN uv sync --no-dev
COPY config.py crypto_store.py auth.py server.py ./
EXPOSE 8000
CMD ["uv", "run", "python", "server.py"]
