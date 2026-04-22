#!/bin/bash
set -e

cd "$(dirname "$0")"

if ! command -v python3 &>/dev/null; then
  echo "Python 3 requis."
  exit 1
fi

if [ ! -d ".venv" ]; then
  echo "Création de l'environnement virtuel…"
  python3 -m venv .venv
fi

source .venv/bin/activate

echo "Installation des dépendances…"
pip install -q -r requirements.txt

echo ""
echo "  Network Graph  →  http://localhost:5000"
echo "  (Ctrl+C pour arrêter)"
echo ""

python app.py
