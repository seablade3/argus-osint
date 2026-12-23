#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo
echo "  ARGUS tool pack installer"
echo "  -------------------------"

if command -v uv >/dev/null 2>&1; then
  if [[ ! -x .tools-venv/bin/python ]]; then uv venv .tools-venv --python 3.13; fi
  uv pip install --python .tools-venv/bin/python sherlock-project maigret holehe
else
  if [[ ! -x .tools-venv/bin/python ]]; then python3 -m venv .tools-venv; fi
  .tools-venv/bin/python -m pip install --upgrade pip
  .tools-venv/bin/python -m pip install sherlock-project maigret holehe
fi

echo "[optional] Installing theHarvester (needs Python 3.14)..."
if command -v uv >/dev/null 2>&1; then
  if { [[ -x .tools-harvester-venv/bin/python ]] || uv venv .tools-harvester-venv --python 3.14; } && uv pip install --python .tools-harvester-venv/bin/python "git+https://github.com/laramies/theHarvester.git"; then
    echo "  theHarvester installed."
  else
    echo "  theHarvester was skipped. ARGUS still works without it."
  fi
else
  echo "  uv not found; skipping theHarvester (it needs Python 3.14)."
fi

if [[ "${1:-}" == "--with-spiderfoot" ]]; then
  echo "[optional] Installing SpiderFoot into tools/spiderfoot..."
  if [[ ! -f tools/spiderfoot/sf.py ]]; then
    mkdir -p tools
    git clone --depth 1 https://github.com/smicallef/spiderfoot.git tools/spiderfoot
  fi
  if command -v uv >/dev/null 2>&1; then
    # SpiderFoot 4.0 pins older libraries, so it gets a Python 3.10 environment.
    if { [[ -x .tools-spiderfoot-venv/bin/python ]] || uv venv .tools-spiderfoot-venv --python 3.10; } && uv pip install --python .tools-spiderfoot-venv/bin/python -r tools/spiderfoot/requirements.txt; then
      echo "  SpiderFoot installed."
    else
      echo "  SpiderFoot was skipped. ARGUS still works without it."
    fi
  elif command -v python3.10 >/dev/null 2>&1; then
    if [[ ! -x .tools-spiderfoot-venv/bin/python ]]; then python3.10 -m venv .tools-spiderfoot-venv; fi
    .tools-spiderfoot-venv/bin/python -m pip install -r tools/spiderfoot/requirements.txt || echo "  SpiderFoot dependencies did not fully install."
  else
    echo "  SpiderFoot was skipped (needs uv or Python 3.10). ARGUS still works without it."
  fi
fi

echo "[optional] Installing PhoneInfoga..."
if [[ -x tools/bin/phoneinfoga ]]; then
  echo "  PhoneInfoga is already installed."
else
  mkdir -p tools/bin
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) pfi_asset=phoneinfoga_Linux_x86_64.tar.gz ;;
    Linux-aarch64|Linux-arm64) pfi_asset=phoneinfoga_Linux_arm64.tar.gz ;;
    Darwin-x86_64) pfi_asset=phoneinfoga_Darwin_x86_64.tar.gz ;;
    Darwin-arm64) pfi_asset=phoneinfoga_Darwin_arm64.tar.gz ;;
    *) pfi_asset="" ;;
  esac
  if [[ -n "$pfi_asset" ]] && curl -fsSL "https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/${pfi_asset}" | tar -xz -C tools/bin; then
    chmod +x tools/bin/phoneinfoga 2>/dev/null || true
    echo "  PhoneInfoga installed."
  else
    echo "  PhoneInfoga was skipped. ARGUS still works without it."
  fi
fi

echo
echo "  Restart the ARGUS server, then open Tool Deck to confirm what is ready."
echo
