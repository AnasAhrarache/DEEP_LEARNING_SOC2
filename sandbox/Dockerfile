# Runs one simulated response action. Build with: scripts/platform/setup.ps1
# Build context: src/cybersoc/sandbox (only executor.py is copied).
FROM python:3.12-alpine
COPY executor.py /app/executor.py
USER 65534:65534
ENTRYPOINT ["python", "-I", "-B", "/app/executor.py"]
