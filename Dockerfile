FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN useradd --system --uid 10001 --create-home kkm
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py alerts.py alert_catalog.py ./
COPY templates ./templates
COPY static ./static
RUN mkdir -p /data && chown -R kkm:kkm /data /app
USER kkm
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=3)"
CMD ["gunicorn","--bind","0.0.0.0:8080","--workers","1","--threads","4","--timeout","120","app:app"]
