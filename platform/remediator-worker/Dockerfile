FROM python:3.11-slim
RUN groupadd -g 1050 secops && useradd -u 1050 -g 1050 -m secops
RUN apt-get update && apt-get install -y iputils-ping curl && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir fastapi uvicorn pydantic
WORKDIR /app
COPY app/ /app/
CMD ["uvicorn", "signer_service:app", "--host", "0.0.0.0", "--port", "8001"]
