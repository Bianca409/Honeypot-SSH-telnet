FROM python:3.12-slim

# Creem un utilizator non-root pentru securitate
RUN useradd -m -u 1000 appuser

WORKDIR /app

# Instalam dependentele
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiem codul sursa cu permisiuni pentru userul non-root
COPY --chown=appuser:appuser . .

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Setam permisiunile pentru userul non-root
RUN mkdir -p /app/data && chown -R appuser:appuser /app/data
USER appuser

CMD ["python", "-m", "src.main"]
