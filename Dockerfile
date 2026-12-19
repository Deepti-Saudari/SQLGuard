FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY artifacts ./artifacts
COPY start_api.py ./start_api.py
RUN pip install --no-cache-dir ".[api,org,ml]" \
    && groupadd --gid 10001 sqlguard \
    && useradd --uid 10001 --gid 10001 --create-home sqlguard \
    && mkdir -p /var/lib/sqlguard \
    && chown -R sqlguard:sqlguard /app /var/lib/sqlguard
USER sqlguard
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PORT','10000')+'/ready', timeout=3)"
CMD ["python", "start_api.py"]
