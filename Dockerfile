FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY tests/ ./tests/
COPY data/ ./data/

RUN mkdir -p /app/reports

CMD ["python", "-m", "voiceguard", "audit", "--input", "data/sample_transcripts.json", "--policies", "data/policies.json", "--output", "reports/sample_audit_report.json", "--pretty"]
