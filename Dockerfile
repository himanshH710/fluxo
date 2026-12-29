FROM python:3.11-slim

WORKDIR /app

# Install system dependencies needed by psycopg and other packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency manifest first for better layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the application
COPY . .

# The server binds to 0.0.0.0 inside the container; TLS is handled by the proxy.
EXPOSE 8000

CMD ["python", "-m", "server.run", "--host", "0.0.0.0", "--port", "8000", "--allow-plain-http"]
