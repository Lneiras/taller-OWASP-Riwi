# Guía del coder — Reto OWASP Top 10 (5 días)

## Objetivo
Realizar un ciclo de trabajo de seguridad: reconocer el riesgo, reproducirlo de forma controlada, determinar impacto, proponer una corrección de código/configuración, implementar hardening y demostrar que la corrección funciona sin romper el caso de uso.

## Reglas
- Trabaja únicamente en `http://localhost:8080` y servicios definidos en este Docker Compose.
- No ataques el host, Docker Engine, otros contenedores, redes o servicios externos.
- No uses herramientas de escaneo fuera del alcance. Evita fuzzing masivo; las pruebas manuales y solicitudes puntuales son suficientes.
- No publiques capturas que incluyan secretos reales. Todo lo que ves es ficticio.
- Mantén una bitácora y documenta pruebas antes/después.

## Plan semanal

### Día 1 — Reconocimiento, A01, A02 y A07
1. Levanta el laboratorio y registra versiones/servicios/puertos visibles.
2. Inspecciona el menú y prueba el flujo con usuarios demo.
3. Evalúa acceso a factura/objeto, almacenamiento de secretos, login, sesiones y cookies.
4. Entrega: mapa de superficie de ataque, 3 hallazgos, evidencia y propuesta de remediación.

### Día 2 — A03 Injection, A04 Insecure Design
1. Evalúa el simulador de búsqueda de usuarios y el formulario de mensaje reflejado.
2. Observa cómo se representa la entrada en la respuesta.
3. Analiza la lógica del cupón: elegibilidad, límites, repetición, reglas de negocio y cálculo server-side.
4. Entrega: reproducción segura, riesgo/impacto, cambio de código o pseudocódigo corregido, pruebas de regresión.

### Día 3 — A05, A06 y A08
1. Revisa respuestas, configuración, variables de entorno y cabeceras.
2. Prepara un inventario de dependencias: nombre, versión, uso, criticidad, soporte, fuente, proceso de actualización y riesgos.
3. Analiza integridad de datos/artefactos: confianza en metadatos, firmas, validación, pipeline, revisión y procedencia.
4. Entrega: checklist de hardening y plan de actualización con prioridad.

### Día 4 — A09 y A10
1. Evalúa qué se registra, qué información sensible se expone y cómo se visualiza.
2. Verifica el SSRF simulado solo contra el mock interno (`mock-internal:8090`).
3. Diseña mitigación: validación estricta, allowlist de destinos, DNS/IP validation, controles de egress y límites de respuesta/tiempo.
4. Entrega: estrategia de logging/alertas, SSRF threat model y mitigaciones.

### Día 5 — Hardening, retest y presentación
1. Implementa correcciones seleccionadas (mínimo 4, al menos 2 en código y 2 en configuración/controles).
2. Repite los casos de prueba; registra resultados esperados y obtenidos.
3. Verifica que no se afecten los flujos funcionales.
4. Presenta un resumen de 10 minutos: hallazgos priorizados, cambios, evidencias de retest, riesgo residual y siguientes pasos.

## Evidencias que deben entregar
- Informe por vulnerabilidad: ruta, categoría, descripción, precondiciones, pasos mínimos de reproducción, impacto, severidad justificada, evidencia, solución y retest.
- Matriz de riesgos priorizada.
- Diff o archivos modificados (no solo recomendaciones).
- Pruebas de regresión/hardening antes y después.
- Presentación final y reflexión sobre riesgo residual.

## Criterios de aceptación mínimos
- Hallazgo reproducible con evidencia clara y sin exceder el alcance.
- Corrección en servidor, no solo en frontend.
- Validación de entrada y encoding contextual donde aplique.
- Revisión de controles de autorización y autenticación.
- Pruebas negativas y positivas después de hardening.
- Explicación del tradeoff y riesgo residual.
