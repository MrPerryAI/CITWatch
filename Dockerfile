FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001 /data
COPY *.py services.json ./
COPY static static
COPY templates templates
COPY tests tests
ENV DATABASE=/data/watch.sqlite PYTHONDONTWRITEBYTECODE=1
USER 10001
CMD ["python","app.py"]
