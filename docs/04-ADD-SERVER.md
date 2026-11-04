# Añadir un servidor

## Método recomendado
Use `Setup-AuditPlatform.ps1` → **Add remote Linux server**. El asistente encadena:
1. comprobación SSH e instalación del agente;
2. token de enrollment de un solo uso;
3. identidad UUID estable;
4. generación local de clave privada y CSR;
5. firma por la CA del Hub;
6. configuración `tls://HUB:8883`;
7. reinicio del publisher y drenaje de cola.

## Validación
En el servidor agente:
```bash
sudo auditctl status
sudo auditctl queue status
```
Debe aparecer `mqtt.enabled=true`, `mqtt.state=online` y finalmente `queue.pending=0`.
