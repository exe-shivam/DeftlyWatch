# DeftlyWatch REST API v1

All `/api/v1/*` endpoints (except `/api/v1/agents/enroll` and `/api/v1/agents/report`) require `Authorization: Bearer dw_live_<token>` and enforce RBAC (`viewer < operator < admin`) and per-client rate limiting.

| Method | Endpoint | Min Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/fleet/summary` | `viewer` | Fleet health totals and group/environment breakdown |
| `GET` | `/api/v1/hosts?q=&group=&env=` | `viewer` | Search and filter monitored hosts |
| `POST` | `/api/v1/hosts/meta` | `operator` | Assign host group, environment, and labels |
| `GET` | `/api/v1/incidents?status=` | `viewer` | List persistent incidents |
| `POST` | `/api/v1/incidents/transition` | `operator` | Acknowledge, snooze, or resolve an incident |
| `GET` | `/api/v1/maintenance` | `viewer` | List scheduled maintenance windows |
| `POST` | `/api/v1/maintenance` | `operator` | Schedule a maintenance silencing window |
| `GET` | `/api/v1/audit` | `admin` | Query persistent security audit events |
| `GET` | `/api/v1/export/samples.csv?server=` | `viewer` | Export formula-safe CSV historical samples |
| `POST` | `/api/v1/agents/{id}/rotate` | `admin` | Rotate an enrolled agent's bearer token |
| `POST` | `/api/v1/agents/{id}/revoke` | `admin` | Revoke an agent (requires `{"confirm_destructive":true}`) |
