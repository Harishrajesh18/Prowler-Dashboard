#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv-prowler"

python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/pip" install --no-cache-dir --upgrade pip uv
"${VENV_DIR}/bin/uv" pip install --python "${VENV_DIR}/bin/python" prowler
"${VENV_DIR}/bin/prowler" --version
echo "Prowler CLI installed successfully at ${VENV_DIR}/bin/prowler"
