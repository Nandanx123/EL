# ─────────────────────────────────────────────────────────────
# SentinelX — Network Intrusion Detection and Triage
# Docker image — Python 3.11 slim + all dependencies
# ─────────────────────────────────────────────────────────────
FROM python:3.11-slim

LABEL maintainer="Chandra Sekhar Chakraborty <chakrabortychandrasekhar185@gmail.com>"
LABEL description="SentinelX — Network operations dashboard with explainable detection"

# System dependencies for scientific Python stack
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libgomp1 \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Install only runtime dependencies, without notebooks and training packages.
COPY requirements-deploy.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements-deploy.txt

# Copy application source
COPY . .

# Create necessary runtime directories
RUN mkdir -p data/raw data/processed data/samples data/runtime models docs/screenshots \
    && useradd --create-home --uid 10001 app \
    && chown -R app:app /app

USER app

# Expose Streamlit default port
EXPOSE 8501

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8501/_stcore/health || exit 1

# Default command — launch Streamlit dashboard
CMD ["streamlit", "run", "dashboard/app.py", \
     "--server.port=8501", \
     "--server.address=0.0.0.0", \
     "--server.headless=true", \
     "--browser.gatherUsageStats=false"]
