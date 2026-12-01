FROM ghcr.io/wh1isper/mcp-email-server:1.17.0@sha256:3ffd7658d976ee2c70e7b090dccee607aa062b72164cba91ab8e9513a2331fef

WORKDIR /app

# Install pinned proxy dependencies into the upstream /app/.venv environment.
COPY requirements-proxy.txt /app/requirements-proxy.txt
RUN /usr/local/bin/pip --python /app/.venv/bin/python install --no-cache-dir -r /app/requirements-proxy.txt

# Copy fail-closed auth proxy and container startup supervisor.
COPY src/ /app/src/
COPY docker/start.sh /app/start.sh

# Ensure LF line endings (guards against Windows CRLF checkouts) and non-root permissions.
RUN sed -i 's/\r$//' /app/start.sh && \
    chmod 0755 /app/start.sh && \
    chmod -R a+rX /app/src

# Strictly read-only Yahoo IMAP defaults (SMTP variables intentionally omitted).
ENV PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    PORT=8080 \
    UPSTREAM_URL=http://127.0.0.1:9557 \
    MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.yahoo.com \
    MCP_EMAIL_SERVER_IMAP_PORT=993 \
    MCP_EMAIL_SERVER_IMAP_SSL=true \
    MCP_EMAIL_SERVER_IMAP_START_SSL=false \
    MCP_EMAIL_SERVER_IMAP_VERIFY_SSL=true \
    MCP_EMAIL_SERVER_ALLOWED_MUTATIONS="" \
    MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS="" \
    MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_DOWNLOAD=false \
    MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_CONTENT=false \
    MCP_EMAIL_SERVER_ENABLE_PGP_DECRYPTION=false \
    MCP_EMAIL_SERVER_ALLOW_PROTOCOL_COMMANDS=false \
    MCP_ENABLE_DNS_REBINDING_PROTECTION=true \
    MCP_ALLOWED_HOSTS=127.0.0.1:9557,localhost:9557

USER nobody
EXPOSE 8080

ENTRYPOINT ["/usr/bin/tini", "--", "/app/start.sh"]
CMD []
