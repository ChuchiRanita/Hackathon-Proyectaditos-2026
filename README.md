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

## Comprobar el API

Abre <http://localhost:3001/api/health> en el navegador o ejecuta:

```powershell
Invoke-RestMethod http://localhost:3001/api/health
```

La respuesta esperada es:

```json
{
  "status": "ok",
  "database": "connected"
}
```

La interfaz también consulta esta ruta y muestra el estado real de conexión al
API y a SQLite.

## Sitios protegidos

La interfaz permite registrar, buscar, filtrar, editar, pausar/reactivar y
eliminar sitios. Todos los registros nuevos quedan pendientes de verificación.
La propiedad se puede comprobar mediante un registro DNS TXT antes de habilitar
futuros análisis. El monitoreo externo solo consulta sitios activos con
propiedad DNS verificada; consulta la sección de monitoreo para sus límites.

### Roles y acceso

Las cuentas con correo verificado que coincidan con `VITE_ADMIN_EMAILS` o
`VITE_ADMIN_DOMAINS` en `apps/frontend/.env` reciben el rol **Administrador**.
Las demás cuentas verificadas reciben el rol **Ciudadano** y solo ven el
analizador de protección ciudadana. Las listas aceptan varios valores separados
por comas.

El frontend oculta la administración a ciudadanos y el API valida también el
token de Firebase y los permisos para todas las rutas `/api/sites`. Configura
los mismos correos y dominios en `apps/backend/.env` (`ADMIN_EMAILS`,
`ADMIN_DOMAINS`) y define `FIREBASE_PROJECT_ID`. Usa
`apps/backend/.env.example` como referencia. Las variables `VITE_*` se publican
en el navegador; la autorización real del API utiliza la configuración privada
del backend.

Rutas disponibles:

- `GET /api/sites?search=texto&status=pending_verification`
- `GET /api/sites/stats`
- `GET /api/sites/:id`
- `POST /api/sites`
- `PUT /api/sites/:id`
- `PATCH /api/sites/:id/status` con `{ "status": "paused" }` o `{ "status": "active" }`
- `DELETE /api/sites/:id`
- `GET /api/sites/:id/verification`
- `POST /api/sites/:id/verification/challenge`
- `POST /api/sites/:id/verification/verify`
- `GET /api/sites/:id/demo`
- `POST /api/sites/:id/demo/enable`
- `POST /api/sites/:id/demo/disable`

### Verificación DNS manual

1. En la lista de sitios, abre el menú de acciones del sitio y selecciona
   **Detalles y verificación**.
2. Pulsa **Verificar dominio**. La interfaz muestra el nombre y valor del
   registro TXT; el token original solo se entrega al crear el desafío.
3. En el proveedor DNS del dominio, crea un registro TXT con el nombre completo
   mostrado (`_qro-sentinel-verification.DOMINIO`) y el valor
   `qro-sentinel-verification=TOKEN_GENERADO`.
4. Espera la propagación DNS y pulsa **Verificar ahora**. El desafío vence a
   los 60 minutos. Si venció o agotó los intentos, genera uno nuevo.

La API consulta únicamente ese nombre DNS TXT. Limita la generación a cinco
desafíos por hora y las comprobaciones a quince solicitudes cada diez minutos
por cliente; cada desafío permite cinco intentos.

### Modo de demostración local

Está deshabilitado de forma predeterminada. Para probar sitios locales, configura
estas variables en PowerShell **antes de iniciar** `npm run dev`:

```powershell
$env:SENTINEL_DEMO_MODE = "true"
$env:SENTINEL_DEMO_TARGETS = "http://localhost:5173,http://127.0.0.1:5173"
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
- `POST /api/incidents/executive-report`

## Centro de incidentes y detección

El motor determinista procesa eventos normalizados y agrupa hallazgos por sitio
y regla. Incluye indicadores de disponibilidad, DNS, TLS y encabezados para
monitoreo externo, además de reglas sintéticas de fuerza bruta, inundación HTTP,
reconocimiento de rutas, abuso de API y anomalías de trámites.

Los incidentes conservan cronología, evidencias, confianza, impacto potencial y
mitigaciones recomendadas. Las recomendaciones no bloquean IP ni modifican
servidores. La interfaz identifica claramente los datos simulados y permite
filtrar por origen y severidad.

El botón **Generar informe ejecutivo** usa la clave `AI_API_KEY` del backend y
respeta los filtros actuales de origen y severidad. Requiere una sesión Firebase
verificada autorizada como administradora por el backend, limita la generación
a cinco informes por hora y procesa hasta 200 incidentes por solicitud. A Gemini
solo se envían categorías, reglas, severidades, cantidades, confianza, fechas y
mitigaciones agregadas; no se envían nombres de sitios, evidencias ni eventos en
bruto. El riesgo se deriva de la severidad registrada y las simulaciones
permanecen separadas. Revisa el resultado antes de usarlo para tomar decisiones.
Si Gemini devuelve contenido incompleto o no estructurado, Sentinel presenta un
informe determinista local con una advertencia visible, en vez de confundirlo
con un informe generado por IA.

## Security Lab

El laboratorio genera cinco escenarios ficticios dentro de Sentinel. No lanza
ataques, no genera solicitudes a dominios públicos y no modifica datos de los
sitios. Todos los eventos usan el mismo almacenamiento y motor de detección que
los hallazgos externos, pero quedan marcados `source=simulation` y
`simulated=true`.

El escenario de trámites usa únicamente `TRM-DEMO-2026-000184` y `CIUDADANO
DEMO`. La leyenda **CONTENCIÓN SIMULADA** no representa una acción real. El
botón de limpieza elimina exclusivamente eventos e incidentes simulados.

El laboratorio requiere una sesión Firebase válida de una cuenta incluida en
`ADMIN_EMAILS` o `ADMIN_DOMAINS`, además de `NODE_ENV=development`,
`SENTINEL_LAB_MODE=true` y una conexión local. Configura la misma allowlist del
lado del frontend mediante `VITE_ADMIN_EMAILS` o `VITE_ADMIN_DOMAINS` para que
las cuentas no autorizadas tampoco puedan abrir la interfaz. No expongas el
panel ni las rutas administrativas a redes no confiables.

## Protección ciudadana

El analizador revisa señales locales de riesgo y realiza una comprobación HTTP
limitada con destinos públicos, puertos web estándar y redirecciones solo al
mismo dominio. Bloquea direcciones privadas y reservadas. No confirma por sí
solo que un enlace sea seguro. El análisis de capturas es opcional: configura
`AI_API_KEY` en `apps/backend/.env`; las imágenes PNG, JPG y WEBP se envían a
Google Gemini. La misma clave habilita los informes ejecutivos del centro de
incidentes. La ruta de análisis acepta solicitudes de hasta 10 MiB. Las rutas
requieren una sesión Firebase con correo verificado y tienen límites de
frecuencia.

## Base de datos e historial heredado

La migración 7 crea `site_monitor_state`, `site_monitor_checks`,
`security_events` y `security_incidents`, con índices para consultas por sitio,
fecha, tipo, severidad, simulación e incidente.

Las migraciones 1–6 y las tablas históricas `site_integrations` y
`telemetry_events` se conservan sin cambios destructivos. El agente, sus
adaptadores, las rutas de ingestión y el dashboard anterior ya no están
montados; el código previo se preserva en [archive/](./archive/README.md).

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
- `AI_API_KEY`: clave opcional de Google Gemini para analizar capturas en la
  vista de protección ciudadana y generar informes ejecutivos de incidentes.
- `SENTINEL_DEMO_MODE` y `SENTINEL_DEMO_TARGETS`: controles del modo demostrativo
  local existente; no verifican ni habilitan el monitoreo de un dominio.

No se requieren agentes Node.js, Docker, Docker Compose ni cPanel para ejecutar
el flujo actual; Gemini es opcional para analizar capturas.
