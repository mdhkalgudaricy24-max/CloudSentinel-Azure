#!/usr/bin/env bash
# CloudSentinel - delete every Azure resource created by deploy.sh (stops all credit usage).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

# shellcheck disable=SC1090
source <(tr -d '\r' < deploy/config.env)

echo "This deletes resource group '$RESOURCE_GROUP' and everything in it."
read -r -p "Type the resource group name to confirm: " answer
[ "$answer" = "$RESOURCE_GROUP" ] || { echo "Cancelled."; exit 1; }

az group delete -n "$RESOURCE_GROUP" --yes --only-show-errors
rm -f deploy/.state.env deploy/.alert-params.json bait/leaked-azure.env
echo "Deleted. No CloudSentinel resources remain in Azure."
