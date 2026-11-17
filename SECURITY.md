# Seguridad

Proyecto privado de apoyo a TFG. No incluir información sensible ni pruebas de explotación contra infraestructura ajena en issues, Pull Requests o logs.

## Informe de vulnerabilidades

Comunicar incidencias de seguridad en privado al propietario del repositorio por un canal acordado. Evitar publicar tokens, certificados privados, capturas con IP reales o bases de datos.

## Entorno de despliegue

- Panel Hub en 127.0.0.1; acceder por SSH/SSM o reverse proxy con HTTPS y autenticación.
- Mosquitto interno; TLS/mTLS y ACL por identidad en despliegues remotos.
- No exponer los puertos 8080 ni 1883/8883 a Internet de manera indiscriminada.
- Credenciales por variables/archivos de entorno protegidos, nunca en Git.
- Realizar pruebas que alteren el servidor únicamente en EC2 de staging.

## Riesgos conocidos del paquete v1.7.3

Identidad de eventos no vinculada suficientemente al tópico MQTT, confirmación de entrega no extremo a extremo, instaladores y permisos pendientes de endurecimiento. No se declara listo para producción.
