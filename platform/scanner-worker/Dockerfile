FROM python:3.11-slim
RUN apt-get update && apt-get install -y nmap curl iputils-ping ca-certificates && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pydantic
WORKDIR /app
COPY app/ /app/
CMD ["sleep", "infinity"]
