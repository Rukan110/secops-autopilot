FROM python:3.11-slim
RUN apt-get update && apt-get install -y nmap curl iputils-ping && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir fastapi uvicorn redis pydantic
WORKDIR /app
COPY app/ /app/
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
