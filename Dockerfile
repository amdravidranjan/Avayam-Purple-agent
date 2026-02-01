FROM python:3.11-slim

WORKDIR /app

# Install system dependencies (git is often useful)
RUN apt-get update && apt-get install -y git && rm -rf /var/lib/apt/lists/*

# Install dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir .

# Copy Source Code
COPY src/ /app/src/

# Expose Port
EXPOSE 8000

# Run Server
CMD ["uvicorn", "src.server:app", "--host", "0.0.0.0", "--port", "8000"]
