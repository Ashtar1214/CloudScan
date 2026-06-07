FROM python:3.11-slim

# Install Nmap and whatweb with full update
RUN apt-get update && \
    apt-get install -y --no-install-recommends nmap whatweb && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run with gunicorn but also ensure logs flush immediately
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "2", "--access-logfile", "-", "--error-logfile", "-", "app:app"]