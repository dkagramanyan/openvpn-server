FROM python:3.14-alpine3.24
RUN apk add --no-cache openssl ca-certificates
WORKDIR /app
COPY services/signer/service.py ./service.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8085
# Up = listening. Whether it can sign (the certificate is there and valid) is on the Relay page.
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c 'import os,socket; socket.create_connection(("127.0.0.1", int(os.environ.get("PROFILE_SIGNER_LISTEN","0.0.0.0:8085").rpartition(":")[2])), 5).close()'
CMD ["python", "service.py"]
