FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt cryptography python-dotenv
COPY api ./api
COPY agents ./agents
RUN useradd -m app && mkdir -p /data && chown app /data
USER app
ENV BUILDMARK_ENV=prod BUILDMARK_STATE=/data/state.json
EXPOSE 8000
CMD ["uvicorn", "main:app", "--app-dir", "api", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
