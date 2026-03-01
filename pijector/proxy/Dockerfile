FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY pijector/ ./pijector/

RUN pip install --no-cache-dir .[fastapi]

EXPOSE 8080

CMD ["uvicorn", "pijector.proxy.app:app", "--host", "0.0.0.0", "--port", "8080"]
