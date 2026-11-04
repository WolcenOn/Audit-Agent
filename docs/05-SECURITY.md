# Seguridad

- El Hub HTTP permanece ligado a `127.0.0.1:8080`.
- MQTT local 1883 no se expone públicamente.
- MQTT remoto usa 8883 + mTLS obligatorio.
- Cada agente posee UUID y certificado propios.
- La clave privada del cliente se genera y permanece en el agente.
- Las contraseñas de dashboard no se almacenan en claro.
- Las sesiones usan tokens aleatorios; en SQLite solo se almacena su SHA-256.
- Cookies: `HttpOnly`, `SameSite=Strict`; `Secure` se activará al publicar HTTPS.
- Mantener SSH restringido a la IP administrativa.

Cuando haya dominio, configurar `AUDIT_HUB_COOKIE_SECURE=true` y publicar únicamente 443 mediante Caddy/Nginx.
