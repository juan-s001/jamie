FROM python:3.12-slim

WORKDIR /app
COPY app.py /app/app.py

USER 1000:1000
EXPOSE 8080
CMD ["python3", "/app/app.py", "0.0.0.0", "8080"]
