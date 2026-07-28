#!/usr/bin/env bash
# Stop NovaScan. Scans, findings and reports are kept — ./start.sh brings it all
# back. To also erase the stored data, run: docker compose down -v
set -euo pipefail
cd "$(dirname "$0")"
docker compose --profile demo down
echo "Stopped. Your scan history is preserved; run ./start.sh to continue."
