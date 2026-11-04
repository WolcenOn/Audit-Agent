# Licencias, titularidad y uso académico

## Situación inicial

El repositorio es privado y no se ha concedido una licencia abierta general sobre el código propio. Esta ausencia de licencia **no** elimina obligaciones sobre dependencias de terceros ni determina por sí sola la titularidad de material generado mediante IA.

Antes de redactar una licencia propietaria definitiva, documentar: aportaciones humanas, herramientas de IA empleadas, procedencia de fragmentos reutilizados, condiciones de uso relevantes y posible política de propiedad intelectual de la universidad o TFG.

## Dependencias directas detectadas en src/go.mod v1.7.3

- github.com/eclipse/paho.golang v0.21.0: proyecto Eclipse Paho; verificar los archivos LICENSE/NOTICE concretos de la versión distribuida (EPL-2.0 y alternativas que se identifiquen).
- golang.org/x/crypto v0.31.0: verificar licencia BSD y avisos de la versión.
- modernc.org/sqlite v1.34.5: revisar BSD-3-Clause, componentes incluidos de SQLite y avisos de terceros.

Se deben revisar **todas** las dependencias transitivas de go.mod/go.sum y las licencias del código que se distribuya, no solo estas tres.

## Criterios de distribución

- Mantener el repositorio privado por defecto.
- No incluir licencia MIT/Apache/GPL para todo el proyecto sin decisión explícita.
- No eliminar los avisos de copyright y licencia de terceros.
- Antes de entregar binarios a terceros, generar inventario de dependencias (SBOM), sus textos de licencia y un apartado de atribuciones.
- Esta nota es operativa y no constituye asesoramiento jurídico.
