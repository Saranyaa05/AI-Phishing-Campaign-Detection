FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/app/data CREDENTIALS_DIR=/app/credentials

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN useradd -m -u 10001 app \
 && mkdir -p /app/data/quarantine /app/data/reports /app/data/uploads_temp /app/credentials \
 && chown -R app:app /app
USER app

EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/_stcore/health'%os.getenv('PORT','8501'),timeout=4)"

CMD ["bash", "scripts/start.sh"]
