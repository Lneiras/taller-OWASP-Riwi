# DÍA 3 (A06/A08 - D3-03): imagen base fijada por DIGEST.
# La etiqueta "22-alpine" cambia con el tiempo; el digest (sha256) identifica UNA imagen exacta,
# así cada build usa el mismo sistema base. Tradeoff: los parches de la imagen ya no llegan solos;
# hay que actualizar el digest a propósito (revisión periódica del plan de actualización).
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
WORKDIR /app
# DÍA 3 (D3-03): se copia el lockfile versionado y se instala con "npm ci":
# instala EXACTAMENTE lo que dice package-lock.json, verifica el hash "integrity" de cada paquete
# y falla si package.json y el lockfile no coinciden (en vez de resolver versiones nuevas en silencio).
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .
USER node
EXPOSE 8080
CMD ["node", "server.js"]
