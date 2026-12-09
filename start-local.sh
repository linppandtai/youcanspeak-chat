#!/usr/bin/env sh
# 本地一键启动：默认 3000 端口，启动后自动打开浏览器
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 not found, please install Python 3.9+ first." >&2
  exit 1
fi
PORT="${PORT:-3000}" OPEN_BROWSER=1 exec python3 server.py
