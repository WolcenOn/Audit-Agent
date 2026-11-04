# Audit Platform — Quick Start

## Objetivo
Desplegar un Hub central y añadir servidores Linux monitorizados sin exponer los puertos internos 1883/8080.

## Puertos del Hub
- 22/TCP: SSH, restringido a IP administrativa.
- 8883/TCP: MQTT mTLS para agentes remotos.
- 443/TCP: reservado para HTTPS cuando exista dominio.
- 1883/TCP: solo `127.0.0.1`.
- 8080/TCP: solo `127.0.0.1`.

## Instalación guiada
Desde PowerShell:
```powershell
.\Setup-AuditPlatform.ps1
```
Use la opción 1 para desplegar/actualizar el Hub, opción 2 para crear el primer usuario y opción 3 para añadir servidores.

## Acceso actual al dashboard
Hasta activar el dominio/HTTPS:
```powershell
ssh -i "C:\ruta\hub.pem" -L 8080:127.0.0.1:8080 ubuntu@HUB_IP
```
Abra `http://127.0.0.1:8080/` y autentíquese.
