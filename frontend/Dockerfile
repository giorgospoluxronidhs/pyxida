# syntax=docker/dockerfile:1
# ---------- build stage (glibc: avoids npm's optional-deps bug with rolldown native bindings) ----------
FROM node:24.24.0-trixie-slim AS build
WORKDIR /app
ENV NODE_ENV=development \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_UPDATE_NOTIFIER=false
COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY tsconfig.json vite.config.ts index.html ./
COPY public ./public
COPY src ./src
# devDependencies are installed above (NODE_ENV=development); the bundle itself must be a
# production build, otherwise React ships its development runtime.
ENV NODE_ENV=production
# typecheck (tsc --noEmit, strict) + vite build
RUN npm run build \
 && ! grep -Eqi '<script(\s[^>]*)?>[^<]+</script>|<style|style=' dist/index.html

# ---------- runtime stage ----------
FROM nginxinc/nginx-unprivileged:1.30.6-alpine
# Config and static files are root-owned and read-only for the nginx user (uid 101).
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY nginx/snippets/ /etc/nginx/snippets/
COPY --from=build /app/dist /srv/www
EXPOSE 8080
USER 101
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
