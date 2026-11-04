# Instalación del Hub

## Despliegue
```powershell
.\Deploy-AuditHub.ps1 -Server "HUB_IP" -User "ubuntu" -Key "C:\hub.pem" -MqttUrl "mqtt://127.0.0.1:1883"
```

El servicio queda como `audit-hub.service`, con base de datos `/var/lib/audit-hub/hub.db` y configuración `/etc/audit-hub/environment`.

## Primer usuario
```powershell
.\New-AuditHubUser.ps1 -Server "HUB_IP" -User "ubuntu" -Key "C:\hub.pem" -Username "admin" -Role admin
```
La contraseña se solicita interactivamente y debe tener al menos 12 caracteres.

## Roles
- `viewer`: consulta dashboard, agentes, eventos e incidentes.
- `admin`: incluye permisos administrativos como creación HTTP de tokens de enrollment.

## Comprobación
```powershell
ssh -i "C:\hub.pem" ubuntu@HUB_IP "curl -s http://127.0.0.1:8080/health"
```
