# Autoalojamiento de `envdrop-relay` (Docker + NGINX WSS)

Guía de despliegue para ejecutar el servidor relay ciego y efímero de EnvDrop detrás de un proxy inverso NGINX con TLS (`WSS`).

## Requisitos

- **Docker** y **Docker Compose** (v2).
- Certificados TLS válidos colocados en `deploy/relay/certs/`:
  - `deploy/relay/certs/fullchain.pem`
  - `deploy/relay/certs/privkey.pem`

## Certificados TLS

### Pruebas locales (autofirmado con `openssl`)

```bash
mkdir -p deploy/relay/certs
openssl req -x509 -newkey rsa:4096 -sha256 -days 30 -nodes \
  -keyout deploy/relay/certs/privkey.pem \
  -out deploy/relay/certs/fullchain.pem \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

### Producción (Let's Encrypt / ACME)

Para despliegues accesibles desde Internet, utiliza certificados emitidos por una CA confiable (por ejemplo mediante `certbot` / ACME) y monta o copia `fullchain.pem` y `privkey.pem` en `deploy/relay/certs/` con permisos restrictivos. Recuerda recargar NGINX tras renovar los certificados (`docker compose exec nginx nginx -s reload`).

## Variables de entorno de `envdrop-relay`

| Variable | Valor por defecto en Compose | Descripción |
|---|---|---|
| `ENVDROP_RELAY_BIND` | `0.0.0.0:8080` | Dirección y puerto TCP internos donde escucha el relay HTTP/WebSocket. |
| `ENVDROP_SESSION_TTL_SECS` | `300` | Tiempo de vida máximo (en segundos) de una sala temporal en memoria (alineado con `SESSION_TTL_SECS = 300` de `PROTOCOL.md`). |
| `ENVDROP_MAX_CONN_SECS` | `330` | Duración máxima de una conexión WebSocket antes de cerrarla automáticamente. |
| `ENVDROP_MAX_ROOMS` | `1024` | Número máximo simultáneo de salas efímeras activas en memoria. |
| `ENVDROP_IP_RATE_LIMIT` | `60` | Límite de tasa de conexiones/solicitudes por dirección IP. |
| `ENVDROP_SESSION_MSG_RATE` | `20` | Límite de mensajes por segundo permitidos dentro de una misma sesión. |
| `ENVDROP_TRUST_PROXY` | `true` | Indica si el relay debe respetar las cabeceras `X-Real-IP` / `X-Forwarded-For` enviadas por NGINX. |
| `ENVDROP_LOG` | `info` | Nivel de filtro de trazas operativas (`error`, `warn`, `info`, `debug`). |

## Puesta en marcha y verificación

Desde el directorio `deploy/relay`:

```bash
cd deploy/relay
docker compose up -d --build
```

Comprobar el estado de salud del relay a través de NGINX (añade `-k` si usas certificado autofirmado):

```bash
curl -fsS https://localhost/health
```

Para detener y eliminar los contenedores efímeros:

```bash
docker compose down
```

## Privacidad y no persistencia

- **Sin almacenamiento persistente:** ni `relay` ni `nginx` montan volúmenes de escritura. Ambos contenedores se ejecutan con sistema de archivos raíz en solo lectura (`read_only: true`), capacidades Linux eliminadas (`cap_drop: [ALL]`) y `no-new-privileges:true`.
- **Salas únicamente en memoria:** las sesiones existen exclusivamente en RAM durante su TTL (`300 s` por defecto) y desaparecen por completo al cerrarse o reiniciar el contenedor.
- **Sin logs de acceso en NGINX:** `access_log off` está configurado de forma global y explícita en `/ws` y `/health` para evitar registrar direcciones IP de clientes, rutas o marcas de tiempo.
- **Relay ciego al contenido:** conforme a `PROTOCOL.md`, el relay nunca recibe códigos de invitación, claves derivadas ni secretos en claro; únicamente retransmite sobres JSON cifrados de extremo a extremo.

## Verificación en entorno real entre redes distintas

Antes de utilizar el relay fuera de pruebas locales o etiquetar un release público, valida el stack completo con los datos ficticios de [`../../fixtures/sample.env`](../../fixtures/sample.env) siguiendo estos pasos:

1. **Firewall, DNS y certificados TLS válidos:**
   - Abre únicamente los puertos `80/tcp` (redirección HTTP -> HTTPS) y `443/tcp` (HTTPS/WSS) en el firewall/grupo de seguridad del servidor.
   - Configura un registro DNS apuntando a la IP pública del servidor y genera certificados válidos mediante ACME / Let's Encrypt en `deploy/relay/certs/fullchain.pem` y `deploy/relay/certs/privkey.pem` con permisos restrictivos.

2. **Despliegue del stack desde `deploy/relay/`:**
   ```bash
   cd deploy/relay
   docker compose up -d --build
   ```

3. **Verificación TLS/HTTP del endpoint de salud:**
   ```bash
   curl -fsS https://<tu-dominio>/health
   ```
   Debe responder `200 OK` con un certificado TLS válido emitido para `<tu-dominio>` (sin requerir `-k`).

4. **Prueba punta a punta entre dos redes distintas:**
   - Ejecuta `envdrop-app` en dos equipos conectados a redes separadas (por ejemplo, uno en fibra/Wi-Fi corporativo o doméstico y otro en datos móviles / *hotspot*).
   - Configura la URL `wss://<tu-dominio>/ws` en ambos clientes.
   - En el emisor, carga [`../../fixtures/sample.env`](../../fixtures/sample.env), prepara el paquete e inicia la sesión E2EE.
   - En el receptor, introduce el código de invitación, confirma visualmente la coincidencia del **SAS** en ambos equipos, selecciona un archivo destino para validar **Git Protection** y **Smart ENV Merge** (opcionalmente combinando sobre [`../../fixtures/sample-conflict.env`](../../fixtures/sample-conflict.env)), completa la **doble autorización** (receptor y luego emisor) y comprueba la escritura atómica con permisos restrictivos (`0600` en Unix / ACL de usuario en Windows).

5. **Auditoría de logs del servidor:**
   ```bash
   cd deploy/relay
   docker compose logs --tail=100
   ```
   Verifica que **no aparezcan** secretos, nombres de variables, rutas locales ni direcciones IP de clientes en los registros de NGINX (`access_log off`) ni en las trazas operativas de `envdrop-relay`. Consulta también [`../../SECURITY.md`](../../SECURITY.md) para el checklist pre-release completo.
