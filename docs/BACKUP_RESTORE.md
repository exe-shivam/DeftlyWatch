# Backup & Restore Guide — DeftlyWatch

## Backup

DeftlyWatch stores telemetry in `lookout.db`, operational state (`dw_audit_events`, `dw_fleet`, `dw_incidents`, `dw_maintenance_windows`) in `deftlywatch-ops.db`, and users/agents/rules in `lookout-*.json` (`0600`).

- **Programmatic online SQLite backup:** `Store.BackupTo(destPath)` uses `VACUUM INTO ?` for a consistent, lock-safe snapshot and sets `0600` permissions.
- **Docker Compose volume backup:**
  ```bash
  docker compose stop server
  docker run --rm -v deftlywatch_deftlywatch-data:/data -v "$PWD":/backup alpine \
    tar czf /backup/deftlywatch-backup-$(date +%Y%m%d).tar.gz -C /data .
  docker compose start server
  ```

## Restore & Integrity Check

1. Stop the server, extract the archive into the `/data` volume, and verify SQLite integrity:
   ```bash
   sqlite3 /data/lookout.db "PRAGMA integrity_check;"
   ```
2. Start the server (`docker compose up -d`).
