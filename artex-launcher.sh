#!/usr/bin/env bash
set -euo pipefail

ARTEX_DIR="/home/bullet/PROJETOS/ARTEX"
ARTEX_BIN="$ARTEX_DIR/artex-new"
PG_CONTAINER="artex-postgres-1"
PG_SOCK="$ARTEX_DIR/run/pg"
PG_DSN="postgres://artex:artex@/artex?host=$PG_SOCK&sslmode=disable"
ADDR=":8787"
PROXY="127.0.0.1:8788"
DOCKER="docker -H unix:///var/run/docker.sock"

source "$ARTEX_DIR/.env" 2>/dev/null || true

# Carregar mise/nvm para garantir Node >= 20
if command -v mise &>/dev/null; then
    eval "$(mise activate bash 2>/dev/null)" || true
elif [ -s "$HOME/.nvm/nvm.sh" ]; then
    source "$HOME/.nvm/nvm.sh"
    nvm use 22 2>/dev/null || nvm use 20 2>/dev/null || true
fi

echo "==============================="
echo "  ARTEX - AI Pentest System"
echo "==============================="
echo ""

# 1. Garantir que o postgres ta rodando (via compose)
if ! $DOCKER ps --format '{{.Names}}' | grep -q "$PG_CONTAINER"; then
    echo "[*] Subindo PostgreSQL via compose..."
    cd "$ARTEX_DIR" && $DOCKER compose up -d postgres
    sleep 3
    echo "[+] PostgreSQL rodando."
else
    echo "[+] PostgreSQL ja rodando."
fi

# 2. Verificar socket
if [ ! -S "$PG_SOCK/.s.PGSQL.5432" ]; then
    echo "[!] Socket do PostgreSQL nao encontrado em $PG_SOCK"
    echo "[!] Verifique se o compose expoe o socket: ./run/pg:/var/run/postgresql"
    exit 1
fi
echo "[+] Socket PostgreSQL OK."

# 3. Parar container Docker do ARTEX se existir (libera porta 8787)
for c in artex-artex-1 artex-dev; do
    if $DOCKER ps --format '{{.Names}}' 2>/dev/null | grep -q "^${c}$"; then
        echo "[*] Parando container $c..."
        $DOCKER stop "$c" >/dev/null 2>&1 || true
    fi
done

# 4. Matar instancia anterior se existir
if pgrep -f "artex-new.*-addr" >/dev/null 2>&1; then
    echo "[*] Parando instancia anterior..."
    sudo pkill -f "artex-new.*-addr" 2>/dev/null || true
    sleep 1
fi

# 5. Rebuild frontend se houver alteracoes
WEB_DIR="$ARTEX_DIR/web"
OUT_DIR="$WEB_DIR/out"
NEEDS_BUILD=0
if [ ! -d "$OUT_DIR" ] || [ ! -f "$OUT_DIR/index.html" ]; then
    NEEDS_BUILD=1
else
    LATEST_SRC=$(find "$WEB_DIR/src" "$WEB_DIR/next.config.mjs" "$WEB_DIR/package.json" -newer "$OUT_DIR/index.html" 2>/dev/null | head -1)
    if [ -n "$LATEST_SRC" ]; then
        NEEDS_BUILD=1
    fi
fi
if [ "$NEEDS_BUILD" -eq 1 ]; then
    echo "[*] Frontend desatualizado, buildando..."
    cd "$WEB_DIR" && NEXT_EXPORT=1 npx next build
    echo "[+] Frontend buildado."
    echo "[*] Copiando frontend pro embed..."
    rm -rf "$ARTEX_DIR/server/webui/dist/"*
    cp -r "$OUT_DIR/"* "$ARTEX_DIR/server/webui/dist/"
    echo "[*] Recompilando binario Go com frontend embutido..."
    cd "$ARTEX_DIR" && go build -tags embedui -o "$ARTEX_BIN" ./cmd/artex
    echo "[+] Binario recompilado."
else
    echo "[+] Frontend up-to-date."
fi

# 6. Subir artex-middleware (AnarCry gateway MCP)
MIDDLEWARE_DIR="/home/bullet/PROJETOS/artex-middleware"
MIDDLEWARE_BIN="$MIDDLEWARE_DIR/artex-middleware"
MIDDLEWARE_PORT="${MIDDLEWARE_PORT:-9091}"
if [ -x "$MIDDLEWARE_BIN" ]; then
    if ! pgrep -f "artex-middleware" >/dev/null 2>&1; then
        echo "[*] Subindo artex-middleware na porta $MIDDLEWARE_PORT..."
        ANARCRY_JAR="${ANARCRY_JAR:-$(ls -t /opt/anarcry/lib/app/anarcry-*.jar 2>/dev/null | head -1)}" \
        REDIS_URL="${REDIS_URL:-redis://localhost:6379/2}" \
        GATEWAY_PORT="$MIDDLEWARE_PORT" \
        LOG_LEVEL=info \
        nohup "$MIDDLEWARE_BIN" > /tmp/artex-middleware.log 2>&1 &
        sleep 1
        if curl -sf -o /dev/null "http://localhost:${MIDDLEWARE_PORT}/health" 2>/dev/null; then
            echo "[+] artex-middleware rodando (PID $!)."
        else
            echo "[!] artex-middleware falhou ao iniciar, verifique /tmp/artex-middleware.log"
        fi
    else
        echo "[+] artex-middleware ja rodando."
    fi
else
    echo "[!] artex-middleware nao encontrado em $MIDDLEWARE_BIN, pulando."
fi

# 7. Iniciar ARTEX (binario local, conexao via Unix socket)
echo "[*] Iniciando ARTEX em http://localhost${ADDR} ..."
echo ""

cd "$ARTEX_DIR"
sudo ARTEX_PG_DSN="$PG_DSN" \
     ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:-}" \
     ARTEX_LLM_PROVIDER="${ARTEX_LLM_PROVIDER:-anthropic}" \
     ARTEX_LLM_MODEL="${ARTEX_LLM_MODEL:-claude-sonnet-4-6}" \
     "$ARTEX_BIN" -addr "$ADDR" -proxy "$PROXY"
