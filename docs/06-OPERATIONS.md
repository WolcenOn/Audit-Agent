# Operación y mantenimiento

## Servicios
```bash
systemctl status audit-hub
systemctl status mosquitto
systemctl status audit-agent-publisher
```

## Backups
Antes de cambios importantes copie `/var/lib/audit-hub/hub.db`. Para una copia totalmente consistente puede detener brevemente `audit-hub`, copiar la base y volver a arrancar, o usar el mecanismo de backup de SQLite.

## Actualizaciones
Los instaladores preservan credenciales MQTT e identidad enrolada. Verifique siempre `/health` y `auditctl status` tras actualizar.

## Logs
```bash
journalctl -u audit-hub -n 100 --no-pager
journalctl -u mosquitto -n 100 --no-pager
journalctl -u audit-agent-publisher -n 100 --no-pager
```
