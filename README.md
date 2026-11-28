# QRO Sentinel

QRO Sentinel administra y monitorea sitios institucionales. No es un portal
gubernamental. El monitoreo se ejecuta desde el backend central y solo consulta
sitios activos con propiedad verificada mediante DNS TXT.

## Requisitos

- Node.js 20.19+ o 22.12+.
- npm 10+.

SQLite se ejecuta en un archivo local. No requiere instalar un servidor de base
de datos.

## Iniciar en Windows

Abre PowerShell en la carpeta del proyecto:

```powershell
npm install
npm run dev
```

La interfaz estará en <http://localhost:5173> y la API en
<http://localhost:3001>. El backend crea o actualiza `data/qro-sentinel.sqlite`
mediante migraciones incrementales. Los datos se conservan al reiniciar.

Para habilitar el laboratorio local durante el desarrollo, inicia ambos
procesos con estas variables:

```powershell
$env:NODE_ENV = "development"
$env:SENTINEL_LAB_MODE = "true"
npm run dev
```

Security Lab no aparece en la navegación. Se abre con cinco clics rápidos sobre
el logotipo o con `Ctrl+Shift+L`. El backend también exige `NODE_ENV=development`,
`SENTINEL_LAB_MODE=true` y una conexión local. En producción debe usarse
`NODE_ENV=production`; el laboratorio entonces rechaza sus solicitudes.

## Sitios y verificación

El panel conserva el CRUD de sitios, la gestión de estados y la verificación de
propiedad DNS TXT.

1. Abre los detalles de un sitio y genera un desafío.
2. Crea el registro TXT indicado en el proveedor DNS.
3. Espera la propagación y pulsa **Verificar ahora**.

El token se muestra al generarlo y el backend aplica límites a los desafíos y
verificaciones. El modo demostrativo de sitios locales es independiente de la
verificación DNS y no autoriza el monitoreo externo.

## Monitoreo externo

La sección **Monitoreo** realiza comprobaciones HEAD y usa GET limitado solo
cuando HEAD no es compatible. Revisa disponibilidad, latencia, código HTTP,
HTTPS/TLS, expiración del certificado, encabezados de seguridad, DNS y
redirecciones.

- Intervalo predeterminado: 10 minutos; mínimo: 5 minutos.
- Timeout total por comprobación: 5 segundos.
- Una comprobación simultánea por sitio; botón manual con límite de frecuencia.
- Solo sitios activos cuya verificación DNS TXT sigue coincidiendo con el
  dominio registrado.
- Se resuelve DNS antes de conectar, se bloquean IP privadas/reservadas y la
  conexión usa la dirección pública validada. Solo se permiten puertos web
  estándar.
- No se siguen redirecciones a otro dominio ni se envían credenciales,
  formularios o cuerpos de solicitud.
- Una respuesta 403 o 429 se conserva y suspende los checks automáticos durante
  una hora. No se evaden límites.

El intervalo automático puede configurarse con
`SENTINEL_MONITOR_INTERVAL_MINUTES`; valores menores a 5 se limitan a 5. El
monitor mide únicamente comprobaciones externas: no observa todas las
solicitudes recibidas por el sitio y no confirma por sí solo fuerza bruta ni
DDoS.

Rutas principales:

- `GET /api/monitoring/sites`
- `POST /api/monitoring/sites/:siteId/check`
- `GET /api/monitoring/sites/:siteId/history`
- `GET /api/incidents`
- `GET /api/incidents/:id`
- `PATCH /api/incidents/:id/status`

## Centro de incidentes y detección

El motor determinista procesa eventos normalizados y agrupa hallazgos por sitio
y regla. Incluye indicadores de disponibilidad, DNS, TLS y encabezados para
monitoreo externo, además de reglas sintéticas de fuerza bruta, inundación HTTP,
reconocimiento de rutas, abuso de API y anomalías de trámites.

Los incidentes conservan cronología, evidencias, confianza, impacto potencial y
mitigaciones recomendadas. Las recomendaciones no bloquean IP ni modifican
servidores. La interfaz identifica claramente los datos simulados y permite
filtrar por origen y severidad.

## Security Lab

El laboratorio genera cinco escenarios ficticios dentro de Sentinel. No lanza
ataques, no genera solicitudes a dominios públicos y no modifica datos de los
sitios. Todos los eventos usan el mismo almacenamiento y motor de detección que
los hallazgos externos, pero quedan marcados `source=simulation` y
`simulated=true`.

El escenario de trámites usa únicamente `TRM-DEMO-2026-000184` y `CIUDADANO
DEMO`. La leyenda **CONTENCIÓN SIMULADA** no representa una acción real. El
botón de limpieza elimina exclusivamente eventos e incidentes simulados.

Esta versión no tiene autenticación administrativa. El laboratorio se limita
al modo de desarrollo y a conexiones locales, pero **no expongas el panel ni las
rutas administrativas a Internet o redes no confiables** hasta implementar
autenticación de administradores o aislar el servicio detrás de controles
equivalentes.

## Base de datos e historial heredado

La migración 7 crea `site_monitor_state`, `site_monitor_checks`,
`security_events` y `security_incidents`, con índices para consultas por sitio,
fecha, tipo, severidad, simulación e incidente.

Las migraciones 1–6 y las tablas históricas `site_integrations` y
`telemetry_events` se conservan sin cambios destructivos. El agente, sus
adaptadores, las rutas de ingestión y el dashboard anterior ya no están
montados; el código previo se preserva en [archive/](./archive/README.md).
También se retiró del flujo activo el analizador anterior que podía llamar a
Gemini. Gemini no está integrado en la nueva arquitectura.

## Pruebas y compilación

```powershell
npm test
npm run build
```

Las pruebas nuevas usan servidores HTTP locales controlados y no consultan
dominios externos. Cubren reglas de detección, escenarios del laboratorio,
bloqueo de destinos privados, redirecciones, timeouts, límites de respuesta,
asociación de eventos, suspensión por 429 y limpieza aislada de simulaciones.

## Variables de entorno

- `SQLITE_DATABASE_PATH`: ruta opcional de SQLite; por defecto
  `data/qro-sentinel.sqlite`.
- `SENTINEL_MONITOR_INTERVAL_MINUTES`: frecuencia automática; por defecto 10 y
  mínimo 5.
- `SENTINEL_HTTP_FLOOD_THRESHOLD` y `SENTINEL_HTTP_FLOOD_MULTIPLIER`: umbral
  absoluto y multiplicador frente al promedio histórico para la regla de
  incremento HTTP.
- `SENTINEL_LAB_MODE`: debe ser `true` junto a `NODE_ENV=development` para abrir
  Security Lab desde localhost.
- `SENTINEL_DEMO_MODE` y `SENTINEL_DEMO_TARGETS`: controles del modo demostrativo
  local existente; no verifican ni habilitan el monitoreo de un dominio.

No se requieren agentes Node.js, Docker, Docker Compose, cPanel ni Gemini para
ejecutar el flujo actual.
