# Troubleshooting

## El agente no publica
1. `sudo auditctl status`
2. comprobar `mqtt.last_error`;
3. `sudo systemctl status audit-agent-publisher`;
4. verificar salida TCP hacia `HUB:8883`;
5. revisar CA/cert/key en `/etc/audit-agent/credentials`.

## El Hub no recibe eventos
- `/health` debe mostrar `mqtt_ready=true`.
- Mosquitto debe escuchar `127.0.0.1:1883` y `0.0.0.0:8883`.
- Revisar `journalctl -u audit-hub` y `journalctl -u mosquitto`.

## Dashboard redirige a login
Es normal en v1.5. Cree un usuario con `New-AuditHubUser.ps1`.

## Recuperación
Antes de editar SQLite manualmente, crear siempre una copia de `hub.db`.
