# DÍA 5 (A06/A08 - D5-03): imagen base fijada por DIGEST, la MISMA que usa la app (Día 3).
# Antes: "FROM node:22-alpine", una etiqueta que cambia con el tiempo.
# Usar el mismo digest en los dos servicios deja un solo valor que actualizar en la revisión periódica.
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
WORKDIR /mock
COPY server.js .
USER node
EXPOSE 8090
CMD ["node", "server.js"]
