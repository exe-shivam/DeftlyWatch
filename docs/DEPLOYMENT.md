# Deployment Guide — DeftlyWatch

## Docker Compose Deployment

1. Export required bootstrap variables and launch:
   ```bash
   LOOKOUT_TOKEN="$(openssl rand -hex 16)" \
   LOOKOUT_ADMIN_EMAIL="admin@deftly.solutions" \
   LOOKOUT_ADMIN_PASSWORD="change-me-strong-password" \
   LOOKOUT_SECURE_COOKIES="true" \
   LOOKOUT_REQUIRE_AGENT_TOKEN="true" \
   DEFTLYWATCH_REPLAY_GUARD="true" \
     docker compose up -d
   ```
2. `docker-compose.yml` binds `127.0.0.1:8080`, persists data to the `deftlywatch-data` volume (`/data`), runs as non-root user `deftlywatch` (UID `10001`), and checks `/healthz`.

## HTTPS Reverse Proxy (Caddy Example)

```caddyfile
watch.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

## Upgrade Procedure

1. Back up `/data` (see [`docs/BACKUP_RESTORE.md`](BACKUP_RESTORE.md)).
2. Pull new commits: `git pull origin main`.
3. Rebuild and restart: `docker compose up -d --build`.
