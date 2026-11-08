FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m guardian
COPY guardian.py .
USER guardian
ENTRYPOINT ["python", "guardian.py"]
