FROM python:3.12-slim

WORKDIR /app
COPY . .

ENTRYPOINT ["python", "port_scanner.py"]
CMD ["--help"]
