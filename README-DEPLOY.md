# Audit Platform deployment toolkit v1.7.3

Esta versión actualiza agente y Hub a v1.7.3. Añade telemetría SSH incremental, detección determinista de fuerza bruta y un panel de Authentication & Attack Signals, manteniendo eventos estructurados en lugar de almacenar logs crudos.

## Inicio recomendado

```powershell
.\Setup-AuditPlatform.ps1
```

El asistente permite desplegar/actualizar Hub, crear usuarios y añadir un servidor remoto de principio a fin.

## Actualizar el Hub existente

```powershell
.\Deploy-AuditHub.ps1 `
  -Server "3.221.173.46" `
  -User "ubuntu" `
  -Key "C:\ser001.pem" `
  -MqttUrl "mqtt://127.0.0.1:1883"
```

El Hub continúa ligado a `127.0.0.1:8080`. No abra 8080 en AWS.

## Crear el primer usuario

```powershell
.\New-AuditHubUser.ps1 `
  -Server "3.221.173.46" `
  -User "ubuntu" `
  -Key "C:\ser001.pem" `
  -Username "admin" `
  -Role admin
```

La contraseña se solicita de forma interactiva y no se pasa en la línea de comandos. Mínimo 12 caracteres.

## Probar por túnel SSH

```powershell
ssh -i "C:\ser001.pem" -L 8080:127.0.0.1:8080 ubuntu@3.221.173.46
```

Abra `http://127.0.0.1:8080/`. En v1.5 aparecerá la pantalla de login.

## Roles
- `viewer`: dashboard y APIs de consulta.
- `admin`: lo anterior más operaciones administrativas protegidas.

## Añadir nuevos agentes
Use la opción 3 de `Setup-AuditPlatform.ps1` o los scripts individuales. `New-AuditEnrollmentToken.ps1` v1.5 crea el token mediante el CLI local del Hub, por lo que no depende de una API administrativa sin autenticar.

## HTTPS
Todavía no publique el Hub directamente por IP. Cuando disponga del dominio, el siguiente paso será Caddy/HTTPS en 443 y `AUDIT_HUB_COOKIE_SECURE=true`.

## Documentación
Consulte `docs/` para Quick Start, arquitectura, instalación, seguridad, operación y troubleshooting.


## v1.7 Authentication & Attack Detection

Consulta `docs/09-AUTH-ATTACK-DETECTION.md` para eventos, umbrales, privacidad y alcance.
