#!/usr/bin/env bash
# CloudSentinel - deploy to Azure (run from Git Bash, after `az login`).
#
# Azure port of README setup steps 1-8 of the original AWS project:
#   decoy storage + credentials.json + decoy SAS   (was IAM user + S3 honey bucket)
#   Log Analytics + blob diagnostic setting        (was CloudTrail + CloudWatch Logs)
#   Function App + managed identity                (was Lambda + IAM role)
#   Action Group webhook + log alert rule          (was subscription filter)
#   SMTP from the Function                         (was SNS email)
#
# Safe to re-run: existing resources are reused, names are kept in deploy/.state.env.
set -euo pipefail
export MSYS_NO_PATHCONV=1          # stop Git Bash rewriting /subscriptions/... paths

cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
azq()  { az "$@" --only-show-errors | tr -d '\r'; }   # strip Windows CRs from az output

# ---------- config ----------
[ -f deploy/config.env ] || die "deploy/config.env not found"
# shellcheck disable=SC1090
source <(tr -d '\r' < deploy/config.env)
for v in LOCATION RESOURCE_GROUP PLAN HONEY_CONTAINER SAS_POLICY_ID SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASSWORD ALERT_TO; do
  [ -n "${!v:-}" ] || die "set $v in deploy/config.env"
done
ALERT_FROM="${ALERT_FROM:-$SMTP_USER}"
case "$PLAN" in consumption|flex) ;; *) die "PLAN must be consumption or flex" ;; esac

# ---------- tools ----------
command -v az   >/dev/null || die "Azure CLI (az) not found"
command -v func >/dev/null || die "Azure Functions Core Tools (func) not found"
if   [ -x .venv/Scripts/python.exe ]; then PY=.venv/Scripts/python.exe
elif [ -x .venv/bin/python ];         then PY=.venv/bin/python
else die "create the virtual environment first (README: Local setup step 2)"; fi

# ---------- names ----------
if [ -f deploy/.state.env ]; then
  # shellcheck disable=SC1090,SC1091
  source <(tr -d '\r' < deploy/.state.env)
else
  SUFFIX="$(LC_ALL=C tr -dc 'a-z0-9' < /dev/urandom | head -c 6 || true)"
  echo "SUFFIX=$SUFFIX" > deploy/.state.env
fi
DECOY_SA="csdecoy${SUFFIX}"          # decoy storage account (only the honeytoken lives here)
FUNC_SA="csfunc${SUFFIX}"            # Function App's own runtime storage
APP="cloudsentinel-${SUFFIX}"        # Function App
WS="honeytoken-logs"                 # Log Analytics workspace (was CloudWatch log group)
AG="honeytoken-alerts"               # Action Group (was SNS topic)
RULE="honeytoken-trigger"            # alert rule (was subscription filter)

step "Checking Azure login"
SUB="$(azq account show --query name -o tsv)" || die "run: az login"
echo "Subscription: $SUB"

step "Registering resource providers (first run can take a few minutes)"
for ns in Microsoft.Storage Microsoft.Web Microsoft.OperationalInsights Microsoft.Insights Microsoft.AlertsManagement; do
  az provider register --namespace "$ns" --wait --only-show-errors
done

step "Resource group $RESOURCE_GROUP ($LOCATION)"
azq group create -n "$RESOURCE_GROUP" -l "$LOCATION" -o none

step "Storage accounts $DECOY_SA (decoy) and $FUNC_SA (function runtime)"
for sa in "$DECOY_SA" "$FUNC_SA"; do
  azq storage account create -g "$RESOURCE_GROUP" -n "$sa" -l "$LOCATION" \
    --sku Standard_LRS --kind StorageV2 --https-only true \
    --min-tls-version TLS1_2 --allow-blob-public-access false -o none
done
DECOY_ID="$(azq storage account show -g "$RESOURCE_GROUP" -n "$DECOY_SA" --query id -o tsv)"

step "Decoy container, credentials.json, stored access policy and SAS"
DECOY_CONN="$(azq storage account show-connection-string -g "$RESOURCE_GROUP" -n "$DECOY_SA" --query connectionString -o tsv)"
STORAGE_CONNECTION_STRING="$DECOY_CONN" HONEY_CONTAINER="$HONEY_CONTAINER" SAS_POLICY_ID="$SAS_POLICY_ID" \
  "$PY" setup_decoy.py --bait bait/leaked-azure.env

step "Log Analytics workspace $WS (30-day retention, 0.1 GB/day cap)"
azq monitor log-analytics workspace create -g "$RESOURCE_GROUP" -n "$WS" -l "$LOCATION" \
  --retention-time 30 --quota 0.1 -o none
WS_ID="$(azq monitor log-analytics workspace show -g "$RESOURCE_GROUP" -n "$WS" --query id -o tsv)"

step "Blob diagnostic logs -> Log Analytics (StorageRead/Write/Delete)"
azq monitor diagnostic-settings create --name honeytoken-diag \
  --resource "$DECOY_ID/blobServices/default" --workspace "$WS_ID" \
  --logs '[{"category":"StorageRead","enabled":true},{"category":"StorageWrite","enabled":true},{"category":"StorageDelete","enabled":true}]' \
  -o none

step "Function App $APP ($PLAN plan, Python 3.12)"
if azq functionapp show -g "$RESOURCE_GROUP" -n "$APP" -o none 2>/dev/null; then
  echo "already exists"
elif [ "$PLAN" = "flex" ]; then
  azq functionapp create -g "$RESOURCE_GROUP" -n "$APP" --storage-account "$FUNC_SA" \
    --flexconsumption-location "$LOCATION" --runtime python --runtime-version 3.12 -o none
else
  azq functionapp create -g "$RESOURCE_GROUP" -n "$APP" --storage-account "$FUNC_SA" \
    --consumption-plan-location "$LOCATION" --runtime python --runtime-version 3.12 \
    --functions-version 4 --os-type Linux -o none
fi

step "Managed identity + Storage Blob Data Owner on the decoy container only"
PRINCIPAL="$(azq functionapp identity assign -g "$RESOURCE_GROUP" -n "$APP" --query principalId -o tsv)"
SCOPE="$DECOY_ID/blobServices/default/containers/$HONEY_CONTAINER"
EXISTING="$(azq role assignment list --assignee "$PRINCIPAL" --scope "$SCOPE" --role "Storage Blob Data Owner" --query "length(@)" -o tsv || echo 0)"
if [ "${EXISTING:-0}" = "0" ]; then
  for i in 1 2 3 4 5; do   # new identities take a moment to replicate
    azq role assignment create --assignee-object-id "$PRINCIPAL" --assignee-principal-type ServicePrincipal \
      --role "Storage Blob Data Owner" --scope "$SCOPE" -o none && break
    [ "$i" = 5 ] && die "role assignment failed"
    sleep 15
  done
else
  echo "already assigned"
fi

step "App settings (output hidden: contains SMTP password)"
azq functionapp config appsettings set -g "$RESOURCE_GROUP" -n "$APP" --settings \
  "STORAGE_ACCOUNT_URL=https://${DECOY_SA}.blob.core.windows.net" \
  "HONEY_CONTAINER=$HONEY_CONTAINER" \
  "SAS_POLICY_ID=$SAS_POLICY_ID" \
  "IGNORED_OPERATIONS=GetContainerACL,SetContainerACL" \
  "SMTP_HOST=$SMTP_HOST" "SMTP_PORT=$SMTP_PORT" \
  "SMTP_USER=$SMTP_USER" "SMTP_PASSWORD=$SMTP_PASSWORD" \
  "ALERT_FROM=$ALERT_FROM" "ALERT_TO=$ALERT_TO" > /dev/null

step "Publishing function code (remote build)"
sleep 20
func azure functionapp publish "$APP" --python || { echo "retrying in 60s..."; sleep 60; func azure functionapp publish "$APP" --python; }

step "Getting the function key for the webhook"
KEY=""
for i in $(seq 1 12); do
  KEY="$(azq functionapp function keys list -g "$RESOURCE_GROUP" -n "$APP" --function-name honeytoken_alert --query default -o tsv 2>/dev/null || true)"
  [ -n "$KEY" ] && break
  sleep 15
done
[ -n "$KEY" ] || die "could not read the function key - re-run deploy.sh in a minute"
FUNCTION_URL="$(azq functionapp function show -g "$RESOURCE_GROUP" -n "$APP" --function-name honeytoken_alert --query invokeUrlTemplate -o tsv)"
WEBHOOK="${FUNCTION_URL}?code=${KEY}"

step "Action Group $AG -> Function webhook (common alert schema)"
APP_ID="$(azq functionapp show -g "$RESOURCE_GROUP" -n "$APP" --query id -o tsv)"
azq monitor action-group create -g "$RESOURCE_GROUP" -n "$AG" --short-name csalerts \
  --action azurefunction cloudsentinel "$APP_ID" honeytoken_alert "$WEBHOOK" usecommonalertschema -o none
AG_ID="$(azq monitor action-group show -g "$RESOURCE_GROUP" -n "$AG" --query id -o tsv)"

step "Log alert rule $RULE (every 5 min on StorageBlobLogs)"
DECOY_SA="$DECOY_SA" HONEY_CONTAINER="$HONEY_CONTAINER" RULE="$RULE" LOCATION="$LOCATION" \
WS_ID="$WS_ID" AG_ID="$AG_ID" "$PY" - <<'PYEOF'
import json, os
acct, cont = os.environ["DECOY_SA"], os.environ["HONEY_CONTAINER"]
query = (
    "StorageBlobLogs\n"
    f"| where AccountName == '{acct}'\n"
    "| extend ObjectKey = trim(@'\"', ObjectKey)\n"
    f"| where ObjectKey == '/{acct}/{cont}' or ObjectKey startswith '/{acct}/{cont}/'\n"
    "| where OperationName !in ('GetContainerACL', 'SetContainerACL')\n"
    "| extend EventTime = tostring(TimeGenerated)\n"
    "| project TimeGenerated, CallerIpAddress, OperationName, AuthenticationType, ObjectKey, UserAgentHeader, EventTime"
)
params = {
    "ruleName": {"value": os.environ["RULE"]},
    "location": {"value": os.environ["LOCATION"]},
    "workspaceId": {"value": os.environ["WS_ID"]},
    "actionGroupId": {"value": os.environ["AG_ID"]},
    "query": {"value": query},
}
with open("deploy/.alert-params.json", "w", encoding="utf-8") as f:
    json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
               "contentVersion": "1.0.0.0", "parameters": params}, f, indent=2)
PYEOF
azq deployment group create -g "$RESOURCE_GROUP" -n honeytoken-alert-rule \
  --template-file deploy/alert-rule.json --parameters @deploy/.alert-params.json -o none

{
  echo "SUFFIX=$SUFFIX"
  echo "DECOY_SA=$DECOY_SA"
  echo "APP=$APP"
} > deploy/.state.env

cat <<EOF

============================================================
 CloudSentinel deployed
   Resource group : $RESOURCE_GROUP
   Decoy storage  : $DECOY_SA / container $HONEY_CONTAINER
   Function App   : $APP
   Bait credential: bait/leaked-azure.env
 Test it (README: Azure cloud testing):
   $PY simulate_attacker.py --bait bait/leaked-azure.env
 Then wait 5-15 minutes for the email; run it again to see 403.
 Remove everything when done:  bash deploy/cleanup.sh
============================================================
EOF
