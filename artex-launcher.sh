#!/usr/bin/env bash
set -euo pipefail

# Diretorio do proprio script (repo ARTEX) e o diretorio-pai que contem os
# repos irmaos (artex-middleware, ThirdBrain). Todos podem ser sobrescritos
# por variavel de ambiente para layouts diferentes.
ARTEX_DIR="${ARTEX_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
PROJECTS_DIR="$(dirname "$ARTEX_DIR")"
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
MIDDLEWARE_DIR="${MIDDLEWARE_DIR:-$PROJECTS_DIR/artex-middleware}"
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

# 7. Subir ThirdBrain (Postgres pgvector via compose + binario nativo na 8181)
THIRDBRAIN_DIR="${THIRDBRAIN_DIR:-$PROJECTS_DIR/ThirdBrain}"
THIRDBRAIN_PORT="8181"
TB_DSN="postgres://thirdbrain:thirdbrain_dev@127.0.0.1:5440/thirdbrain?sslmode=disable"
if [ -d "$THIRDBRAIN_DIR" ]; then
    TB_COMPOSE="$THIRDBRAIN_DIR/deploy/compose/docker-compose.yml"
    cd "$THIRDBRAIN_DIR"

    # 7a. Postgres (pgvector) do ThirdBrain - so sobe se a 5440 nao responder.
    # Checa a porta via TCP (e nao o container) porque o DSN conecta em
    # 127.0.0.1:5440 e o Postgres pode estar em outro contexto/daemon docker;
    # assim evita o compose tentar recriar e bater em "port already in use".
    if timeout 2 bash -c ': >/dev/tcp/127.0.0.1/5440' 2>/dev/null; then
        echo "[+] Postgres do ThirdBrain ja acessivel (127.0.0.1:5440)."
    else
        echo "[*] Subindo Postgres do ThirdBrain (pgvector) via compose..."
        if $DOCKER compose -f "$TB_COMPOSE" up -d postgres >/dev/null 2>&1; then
            TB_PG_ST=""
            for _ in $(seq 1 20); do
                TB_PG_ST=$($DOCKER inspect -f '{{.State.Health.Status}}' compose-postgres-1 2>/dev/null || echo "")
                if [ "$TB_PG_ST" = "healthy" ]; then break; fi
                sleep 2
            done
            echo "[+] Postgres do ThirdBrain (status: ${TB_PG_ST:-desconhecido})."
        else
            echo "[!] Falha ao subir Postgres do ThirdBrain."
        fi
    fi

    # 7b. Binarios (build se faltarem ou fonte mais nova)
    TB_BIN="$THIRDBRAIN_DIR/bin/thirdbrain"
    TB_CTL="$THIRDBRAIN_DIR/bin/thirdbrainctl"
    TB_NEEDS_BUILD=0
    if [ ! -x "$TB_BIN" ] || [ ! -x "$TB_CTL" ]; then
        TB_NEEDS_BUILD=1
    else
        TB_NEWER=$(find "$THIRDBRAIN_DIR/cmd" "$THIRDBRAIN_DIR/internal" -name '*.go' -newer "$TB_BIN" 2>/dev/null | head -1 || true)
        if [ -n "$TB_NEWER" ]; then TB_NEEDS_BUILD=1; fi
    fi
    if [ "$TB_NEEDS_BUILD" -eq 1 ]; then
        echo "[*] Buildando binarios do ThirdBrain..."
        if go build -trimpath -o "$TB_BIN" ./cmd/thirdbrain/ && go build -trimpath -o "$TB_CTL" ./cmd/thirdbrainctl/; then
            echo "[+] Binarios do ThirdBrain OK."
        else
            echo "[!] Build do ThirdBrain falhou."
        fi
    fi

    # 7c. Config nativa + DSN (gera se faltar)
    mkdir -p "$THIRDBRAIN_DIR/.secrets"
    TB_DSN_FILE="$THIRDBRAIN_DIR/.secrets/native-dsn.txt"
    TB_CFG="$THIRDBRAIN_DIR/.secrets/native-config.yaml"
    [ -f "$TB_DSN_FILE" ] || printf '%s' "$TB_DSN" > "$TB_DSN_FILE"
    if [ ! -f "$TB_CFG" ]; then
        cat > "$TB_CFG" <<TBCFG
profile: dev
mcp:
  transport: streamable-http
  path: /mcp
  bind: 127.0.0.1:${THIRDBRAIN_PORT}
  max_response_bytes: 32768
auth:
  mode: dev
storage:
  postgres_dsn_file: ${TB_DSN_FILE}
  object_store: private
retrieval:
  mode: hybrid
  top_k_default: 8
  top_k_max: 20
  embedding_provider: local
  query_deadline_ms: 3000
TBCFG
    fi

    # 7d. Migrations (idempotente)
    if [ -x "$TB_CTL" ]; then
        echo "[*] Aplicando migrations do ThirdBrain..."
        if "$TB_CTL" -dsn "$TB_DSN" migrate up >/dev/null 2>&1; then
            echo "[+] Migrations do ThirdBrain aplicadas."
        else
            echo "[!] Migrations do ThirdBrain falharam (DB indisponivel?)."
        fi
    fi

    # 7e. Servidor ThirdBrain na 8181
    if [ -x "$TB_BIN" ]; then
        if ! pgrep -f "bin/thirdbrain -config" >/dev/null 2>&1; then
            echo "[*] Subindo ThirdBrain na porta $THIRDBRAIN_PORT..."
            nohup "$TB_BIN" -config "$TB_CFG" -bind ":$THIRDBRAIN_PORT" > /tmp/thirdbrain.log 2>&1 &
            sleep 2
            if curl -sf -o /dev/null "http://localhost:${THIRDBRAIN_PORT}/livez" 2>/dev/null; then
                echo "[+] ThirdBrain rodando (PID $!)."
            else
                echo "[!] ThirdBrain falhou ao iniciar, verifique /tmp/thirdbrain.log"
            fi
        else
            echo "[+] ThirdBrain ja rodando."
        fi
    fi
    cd "$ARTEX_DIR"
else
    echo "[!] ThirdBrain nao encontrado em $THIRDBRAIN_DIR, pulando."
fi

# 8. Iniciar ARTEX (binario local, conexao via Unix socket)
echo "[*] Iniciando ARTEX em http://localhost${ADDR} ..."
echo ""

cd "$ARTEX_DIR"
sudo ARTEX_PG_DSN="$PG_DSN" \
     ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:-}" \
     ARTEX_LLM_PROVIDER="${ARTEX_LLM_PROVIDER:-anthropic}" \
     ARTEX_LLM_MODEL="${ARTEX_LLM_MODEL:-claude-sonnet-4-6}" \
     "$ARTEX_BIN" -addr "$ADDR" -proxy "$PROXY"
