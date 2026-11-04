# Arquitectura

Cada servidor ejecuta un agente Go con SQLite local. Detecta cambios de estado, genera eventos estructurados y los coloca en una cola persistente antes del transporte.

Los agentes remotos publican al broker central por MQTT v5/QoS1 sobre TLS con certificado cliente. El CN del certificado es el `agent_id` estable y el ACL del broker restringe cada agente a su propio namespace.

El Hub consume `security/+/status` y `security/+/events`, persiste la vista central en SQLite y sirve API/PWA únicamente en `127.0.0.1:8080`.

La interfaz humana usa usuarios `admin`/`viewer`, contraseña derivada con PBKDF2-HMAC-SHA256 (salt aleatorio, 310000 iteraciones) y sesiones aleatorias almacenadas por hash. HTTPS público se añadirá mediante reverse proxy en 443.
