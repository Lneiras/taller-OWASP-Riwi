# Casos de prueba rápidos del instructor

| Caso | Acción | Resultado esperado del baseline vulnerable |
|---|---|---|
| Health | `GET /health` | JSON status ok |
| A01 | login Alice, abrir `/lab/access?id=1002` | muestra factura perteneciente a Bob (vulnerabilidad) |
| A03 simulator | `/lab/injection?q=alice` y comparar con entrada de bypass descrita en clase | el simulador puede devolver todos los usuarios en el patrón configurado |
| A03 XSS | `/lab/xss?text=LAB-MARKER` | texto se refleja en página; prueba HTML inofensivo para observar escape |
| A02 | `/lab/crypto` | muestra contraseñas de cuentas ficticias en claro |
| A04 | abrir cupón y enviar `WEEK100` | concede descuento sin reglas de elegibilidad/consumo |
| A05 | `/lab/config` | divulga variables de demo y headers request; error hygiene/hardening insuficientes |
| A06 | `/lab/components` | revisión de inventario/proceso, sin paquete vulnerable intencional |
| A07 | login | cuentas débiles, sin rate limit, cookie sin flags |
| A08 | submit metadata | almacena nombre/checksum sin validación/procedencia; no escribe archivo |
| A09 | login con username ficticio `TEST-LOG-MARKER` y ver `/lab/logs` | eventos visibles y renderizados sin escape/redacción adecuada |
| A10 | `/lab/ssrf?url=http://mock-internal:8090/metadata-demo` | recibe texto de servicio mock; URL fuera de host permitido muestra bloqueo |


**Reset:** `docker compose restart lab-app` limpia sesiones y datos volátiles.
