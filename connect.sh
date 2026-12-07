#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONTAINER_NAME="${PYRTFUZZ_CONTAINER:-pyrtfuzz}"
# Use the rebuilt image by default.  PYRTFUZZ_IMAGE can still override this
# explicitly, but a plain ./connect.sh must not silently enter the old image.
IMAGE_NAME="${PYRTFUZZ_IMAGE:-pyrtfuzz:snakecharmer-current}"

if ! docker info >/dev/null 2>&1; then
    echo "Docker daemon chưa chạy hoặc user hiện tại chưa có quyền dùng Docker." >&2
    exit 1
fi

IMAGE_MARKER=""
if docker image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
    IMAGE_MARKER="$(docker image inspect -f '{{index .Config.Labels "org.pyrtfuzz.tools"}}' "$IMAGE_NAME" 2>/dev/null || true)"
fi

if ! docker image inspect "$IMAGE_NAME" >/dev/null 2>&1 || [[ "$IMAGE_MARKER" != "full-repo" ]]; then
    echo "[connect] Image $IMAGE_NAME chưa có full-repo tools, đang build..."
    docker build -t "$IMAGE_NAME" -f "$ROOT_DIR/Dockerfile.snakecharmer" "$ROOT_DIR"
fi

if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
    CONTAINER_MARKER="$(docker inspect -f '{{index .Config.Labels "org.pyrtfuzz.tools"}}' "$CONTAINER_NAME" 2>/dev/null || true)"
    CONTAINER_TMP_MOUNT="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/tmp"}}{{.Source}}{{end}}{{end}}' "$CONTAINER_NAME" 2>/dev/null || true)"
    if [[ "$CONTAINER_MARKER" != "full-repo" || "$CONTAINER_TMP_MOUNT" != "/tmp" ]]; then
        echo "[connect] Container $CONTAINER_NAME thiếu image/mount mới, tạo lại"
        docker rm -f "$CONTAINER_NAME" >/dev/null
    fi
fi

if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
    STATUS="$(docker inspect -f '{{.State.Status}}' "$CONTAINER_NAME")"
    if [[ "$STATUS" != "running" ]]; then
        echo "[connect] Starting container $CONTAINER_NAME"
        docker start "$CONTAINER_NAME" >/dev/null
    else
        echo "[connect] Container $CONTAINER_NAME đang chạy"
    fi
    exec docker exec -it "$CONTAINER_NAME" bash
fi

echo "[connect] Creating container $CONTAINER_NAME"
exec docker run -it \
    --name "$CONTAINER_NAME" \
    -v "$ROOT_DIR:/root/PyRTFuzz" \
    -v /tmp:/tmp \
    "$IMAGE_NAME" bash


