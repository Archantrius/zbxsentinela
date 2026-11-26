FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md ./
COPY zbxsentinela ./zbxsentinela
COPY zabbix ./zabbix
COPY config ./config
RUN pip install --no-cache-dir --no-deps . && mkdir -p /app/data

EXPOSE 8000
ENTRYPOINT ["zbxsentinela"]
CMD ["serve", "--worker"]
