# v1.7.3

- Expanded SSH failure parsing for Ubuntu/OpenSSH pre-auth close/disconnect and AllowUsers rejection formats.
- Added `sudo auditctl auth debug` for ephemeral parser diagnostics; raw journal lines are not persisted.
- Existing brute-force correlation remains 5 failures from the same source within 2 minutes.

# Changelog

## 1.7.3

- SSH authentication detection now treats OpenSSH `Invalid user ... from ...` pre-auth rejections as `SSH_LOGIN_FAILED`.
- Deduplicates failure log lines by sshd child PID so one connection is not counted twice when OpenSSH emits both `Invalid user` and `Failed password`.
- This allows brute-force correlation to work when `PasswordAuthentication=no`.


## 1.7.3

- Fixed SSH brute-force correlation across multiple scans.
- Correlation now includes persisted `SSH_LOGIN_FAILED` events from the previous 2 minutes, not only the current journal batch.
- Suppresses duplicate brute-force alerts for the same source while an alert already exists inside the 2-minute window.

## 1.7.3

### Authentication & Attack Detection
- Agent upgraded to v1.7.3.
- Incremental OpenSSH authentication collection from systemd journal.
- New events: `SSH_LOGIN_FAILED`, `SSH_LOGIN_SUCCESS`, `SSH_ROOT_LOGIN`, `SSH_LOGIN_NEW_SOURCE`, `SSH_BRUTE_FORCE_SUSPECTED`.
- Deterministic brute-force correlation: 5 failures from the same source IP within 2 minutes.
- Persists only structured events; raw journal messages are not stored or transported.
- Agent service remains unprivileged and receives read-only journal access through `systemd-journal` when available.

### Dashboard
- Hub upgraded to v1.7.3.
- New Authentication & Attack Signals panel with 24-hour SSH metrics.
- Brute-force and root-login signals feed Attention Required and the existing explainable risk score through their severity.

### Scope
- DDoS and port-scan labels are intentionally deferred until connection/network telemetry is available; v1.7 avoids unsupported attack claims.

# Changelog

## 1.6.0
- Dashboard Intelligence: KPIs de flota, eventos 24h/7d e incidentes recientes.
- Serie horaria de actividad de las últimas 24 horas, incluyendo buckets sin eventos.
- Distribución por severidad y top de tipos de evento en 7 días.
- Panel Attention Required basado en incidentes, agentes no-online y eventos CRITICAL.
- Métricas por agente y vista de detalle desde el dashboard.
- Score de riesgo reciente explicable (100 base; HIGH -7, CRITICAL -15, agente no-online -20).
- Nuevos endpoints autenticados /api/v1/dashboard y /api/v1/agents/{agent_id}.
- Mantiene agente Linux v1.4.0 y compatibilidad con MQTT mTLS v1.4.x.

## 1.5.0
- Hub v1.5.0: login/logout y sesiones persistentes con token aleatorio almacenado por hash.
- Roles iniciales `admin` y `viewer`.
- Contraseñas derivadas con PBKDF2-HMAC-SHA256, salt aleatorio y 310000 iteraciones; no se almacenan contraseñas en claro.
- Cookies `HttpOnly` + `SameSite=Strict`; `Secure` configurable para activarlo al publicar HTTPS.
- Dashboard y APIs de consulta requieren autenticación.
- `/health` permanece público para health checks y `/api/v1/enroll` conserva token one-time para provisioning.
- CLI del Hub para crear usuarios y tokens de enrollment sin exponer APIs administrativas.
- `New-AuditHubUser.ps1` con entrada de contraseña interactiva.
- `New-AuditEnrollmentToken.ps1` usa el CLI local del Hub.
- `Setup-AuditPlatform.ps1` añade flujo guiado para Hub, usuarios y nuevos agentes.
- Documentación inicial en `docs/`.
- Limpieza de CR/LF en metadata remota de enrollment.
- Agente permanece en v1.4.0; no cambia el protocolo MQTT/mTLS validado.

## 1.4.8
- Corrección del parser PowerShell de `Provision-RemoteAgentMTLS.ps1`.
- Configuración mTLS remota validada end-to-end contra el Hub central.

## 1.5.1
- Fix Hub build: add missing `golang.org/x/crypto/bcrypt` import.
- Add `golang.org/x/crypto` dependency to `src/go.mod`.
