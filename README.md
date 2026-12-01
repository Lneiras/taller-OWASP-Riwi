# OWASP Top 10 — Laboratorio semanal (local y aislado)

Proyecto de entrenamiento deliberadamente vulnerable para uso **exclusivo en una máquina local y en un entorno controlado**. Contiene fallas didácticas para que los coders identifiquen, reproduzcan de forma segura, documenten, corrijan y vuelvan a probar.

## Requisitos
- Docker Desktop con Docker Compose v2
- 2 GB de RAM disponibles y acceso a Internet solo durante la construcción de imágenes (para descargar Node/npm)

## Inicio y cierre
En la carpeta del proyecto:

```bash
docker compose up --build
```
Abrir **http://localhost:8080**. La app se publica solo en `127.0.0.1` del host. Para detener:
```bash
docker compose down
```
Para eliminar contenedores y datos efímeros:
```bash
docker compose down --remove-orphans
```

Demo accounts: `alice / alice123`, `bob / bob123`, `admin / admin123`. No usar ni adaptar estos datos a sistemas reales.

## Alcance de seguridad
- Dos servicios: aplicación vulnerable y un servicio interno mock. La red Docker es privada y el mock no publica puertos al host.
- SSRF está restringido por la aplicación al host `mock-internal:8090`; no admite acceso arbitrario a Internet.
- Injection SQL es un simulador didáctico, no ejecuta SQL ni usa una base real.
- La ruta de integridad registra metadatos; no guarda ni ejecuta archivos.
- No hay persistencia de datos real: las colecciones viven en memoria y se reinician al recrear el contenedor.
- No usar en una red corporativa, nube pública, ni para probar terceros. No añadir port-forwarding.

## Rutas
| Ruta | OWASP Top 10 2021 | Enfoque |
|---|---|---|
| `/lab/access?id=1001` | A01 Broken Access Control | IDOR / autorización por objeto |
| `/lab/injection?q=...` | A03 Injection | Simulador de inyección de consulta |
| `/lab/xss?text=...` | A03 Injection | XSS reflejado (renderizado sin escape) |
| `/lab/crypto` | A02 Cryptographic Failures | secretos demo en texto plano |
| `/lab/design` | A04 Insecure Design | reglas de cupón incompletas |
| `/lab/config` | A05 Security Misconfiguration | debug/disclosure/cabeceras |
| `/lab/components` | A06 Vulnerable and Outdated Components | inventario y proceso de revisión (ejercicio documental) |
| `/lab/auth` | A07 Identification and Authentication Failures | contraseñas débiles, sin rate limit |
| `/lab/integrity` | A08 Software and Data Integrity Failures | confianza en metadata de cliente |
| `/lab/logs` | A09 Security Logging and Monitoring Failures | logging y visualización inseguros |
| `/lab/ssrf` | A10 Server-Side Request Forgery | petición al mock interno restringido |

## Entregables de la semana
- `docs/GUIA_CODER.md`: calendario, instrucciones y evidencias.
- `docs/GUIA_INSTRUCTOR.md`: indicadores, evidencias esperadas, ideas de remediación y evaluación.
- `docs/RUBRICA.md`: matriz de calificación sobre 100 puntos.
- `docs/PLANTILLA_INFORME.md`: formato de reporte por hallazgo.

## Reinicio
La aplicación usa datos en memoria. Reiniciar con `docker compose restart lab-app` limpia sesiones y reinicia los datos.
