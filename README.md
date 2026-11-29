# CloudSentinel (Azure) 🍯

Fake Azure credentials and decoy files that **email you and revoke the leaked credential** the moment someone uses them.

This is an Azure migration of [guigoldenboy/aws-honeytoken-detection](https://github.com/guigoldenboy/aws-honeytoken-detection) (MIT). The original's detection logic, alert format and IP geolocation are kept. The AWS services are replaced with Azure equivalents, and one thing is added: an automated response that revokes the leaked credential.

There are two traps, the same as in the original:

1. **A leaked credential.** A SAS token for a decoy Blob container, which you deliberately leave somewhere an attacker would look. Nobody legitimate ever uses it.
2. **A decoy container.** `honey-leaked-credentials`, holding a convincing `credentials.json` that nothing in your infrastructure reads.

If either one is touched, CloudSentinel geolocates the caller, sends you an email and (for the leaked SAS) kills the credential instantly.

---

## Architecture

```mermaid
flowchart LR
    A[Attacker uses leaked SAS<br/>or opens decoy container] --> B[Blob Storage<br/>honey-leaked-credentials]
    B -- diagnostic logs --> C[Log Analytics<br/>StorageBlobLogs]
    C -- KQL alert rule<br/>every 5 min --> D[Action Group<br/>webhook]
    D -- Common Alert Schema --> E[Azure Function<br/>honeytoken-alert]
    E -- delete stored access policy --> B
    E -- ip-api.com --> F[Geolocation]
    E -- SMTP --> G[Email alert]
```

### AWS → Azure mapping

| Original (AWS) | CloudSentinel (Azure) | File |
|---|---|---|
| IAM user `honeytoken-backup-svc` + access key (bait) | Container SAS bound to stored access policy `honeytoken-backup-svc` | `setup_decoy.py` |
| S3 bucket `honey-leaked-credentials` + `credentials.json` | Blob container `honey-leaked-credentials` + the same `credentials.json` | `setup_decoy.py`, `decoy/` |
| S3 bucket for CloudTrail logs | not needed (logs go straight to Log Analytics) | – |
| CloudTrail + S3 data events | Blob diagnostic setting (StorageRead/Write/Delete) | `deploy/deploy.sh` |
| CloudWatch log group `honeytoken-logs` | Log Analytics workspace `honeytoken-logs` | `deploy/deploy.sh` |
| Subscription filter `honeytoken-trigger` | Log alert rule `honeytoken-trigger` (KQL) | `deploy/alert-rule.json` |
| Lambda `honeytoken-alert` | Azure Function `honeytoken-alert` (Python 3.12) | `function_app.py`, `detector.py` |
| ip-api.com geolocation | unchanged | `alerts.py` |
| SNS email | SMTP email sent by the Function | `alerts.py` |
| *(manual "revoke credentials")* | **Automated:** Function deletes the stored access policy | `responder.py` |
| IAM role for Lambda | Managed identity with *Storage Blob Data Owner* on the decoy container only | `deploy/deploy.sh` |

### What it catches

| Scenario | How it shows up in the logs | Alert | Automated response |
|---|---|---|---|
| **Someone found your leaked credential** (repo, old `.env`, paste site) and uses it | `AuthenticationType = SAS` on the decoy container | 🚨 SAS HONEYTOKEN TRIGGERED | Stored access policy deleted, so the leaked SAS returns **403** from then on |
| **Someone already inside** browses to the decoy container with real access | Account key / OAuth access to the decoy container | 🚨 BLOB HONEYTOKEN TRIGGERED | None (it's not the SAS). Investigate the caller identity. |

Failed attempts are logged too, so an attacker retrying the revoked SAS keeps generating alerts.

### Alert format

```
🚨 SAS HONEYTOKEN TRIGGERED 🚨

fake Azure Storage SAS credentials were used. an attacker may have found exposed Azure keys.

Event: GetBlob
Container: honey-leaked-credentials
Blob: credentials.json
Auth: SAS
Time: 2026-11-27T10:14:02.123Z
Source IP: 185.220.101.45
Location: Frankfurt am Main, Germany
User Agent: azsdk-python-storage-blob/12.x Python/3.12 (Windows-11)

Automated response: stored access policy 'honeytoken-backup-svc' deleted - leaked SAS revoked

investigate immediately and confirm the credential is revoked.
```

---

## Project structure

```
CloudSentinel-Azure/
├── function_app.py          Azure Function (HTTP trigger) - replaces the Lambda handler
├── detector.py              Parses Azure Monitor alerts (StorageBlobLogs fields), classifies events
├── alerts.py                ip-api geolocation + original alert templates + SMTP
├── responder.py             Automated response: revokes the decoy SAS policy
├── setup_decoy.py           Creates container, credentials.json, stored access policy, SAS
├── simulate_attacker.py     Uses the leaked SAS like an attacker would (testing)
├── decoy/credentials.json   The decoy file (same content as the original)
├── samples/alert_sas_getblob.json   Azure Monitor alert payload for local testing
├── tests/test_detector.py   38 unit tests
├── host.json, requirements.txt, local.settings.json, .funcignore
├── deploy/
│   ├── config.env           Your Azure + email settings (edit before deploying)
│   ├── deploy.sh            One-command Azure deployment
│   ├── alert-rule.json      ARM template for the log alert rule
│   └── cleanup.sh           Deletes everything from Azure
├── requirements-dev.txt, pytest.ini, .gitignore, LICENSE
```

---

## Prerequisites (Windows 11)

Open the folder in VS Code and switch the terminal to **Git Bash** (the ⌄ next to `+` → Git Bash). Check your tools:

```bash
py -3.12 --version    # Python 3.12.x
node --version        # Node.js (needed for Azurite)
azurite --version     # Azurite
func --version        # 4.x  (Azure Functions Core Tools v4)
az --version          # Azure CLI - only needed for Azure deployment
```

Install only what's missing:

| Tool | Install |
|---|---|
| Node.js LTS | https://nodejs.org (then reopen VS Code) |
| Azurite | `npm install -g azurite` |
| Azure Functions Core Tools v4 | `winget install Microsoft.Azure.FunctionsCoreTools` (then reopen VS Code) |
| Azure CLI | `winget install -e --id Microsoft.AzureCLI` (then reopen VS Code) |

---

## Part 1: Run and test locally (₹0, no Azure account used)

### 1. Create the virtual environment (once)

In Git Bash, inside the project folder:

```bash
py -3.12 -m venv .venv
source .venv/Scripts/activate
pip install -r requirements-dev.txt
```

Your prompt now starts with `(.venv)`. Run `source .venv/Scripts/activate` in every new terminal you use for this project.

### 2. Run the unit tests

```bash
python -m pytest
```

✅ Expected: `38 passed`.

### 3. (Optional) Configure real email alerts

Without this step the alert is printed in the Function's terminal instead of emailed, and everything else still works.

1. Google Account → Security → turn on **2-Step Verification** → search **App passwords** → create one named `CloudSentinel` and copy the 16 characters.
2. In `local.settings.json` fill in:
   ```json
   "SMTP_USER": "yourname@gmail.com",
   "SMTP_PASSWORD": "abcdabcdabcdabcd",
   "ALERT_FROM": "yourname@gmail.com",
   "ALERT_TO": "yourname@gmail.com"
   ```

### 4. End-to-end test

You need **three Git Bash terminals** (click `+` in the terminal panel).

**Terminal 1: start Azurite (local Blob Storage).** Leave it running.

```bash
azurite --silent --location .azurite --skipApiVersionCheck
```

**Terminal 2: create the decoy, play the attacker, then start the Function**

```bash
source .venv/Scripts/activate
python setup_decoy.py
python simulate_attacker.py
func start
```

✅ Expected:
- `setup_decoy.py` prints the container, policy and `decoy SAS written to bait/leaked.env`. That file is your planted credential.
- `simulate_attacker.py` prints `ACCESS GRANTED - read credentials.json: {"db_password": ...}`.
- `func start` ends with `honeytoken_alert: [POST] http://localhost:7071/api/honeytoken-alert`. Leave it running.

**Terminal 3: fire the alert and verify the response**

Azurite doesn't produce Azure Monitor logs, so locally we send the exact payload Azure Monitor would send:

```bash
source .venv/Scripts/activate
curl -s -X POST http://localhost:7071/api/honeytoken-alert -H "Content-Type: application/json" -d @samples/alert_sas_getblob.json
python simulate_attacker.py
```

✅ Expected:
- `curl` returns JSON with `"type": "SAS_CREDENTIAL"` and `"response": "stored access policy 'honeytoken-backup-svc' deleted - leaked SAS revoked"`.
- Terminal 2 shows the alert, and your inbox gets it if step 3 is done (`"emailed": true`).
- `simulate_attacker.py` now prints `BLOCKED - HTTP 403 AuthorizationFailure (leaked SAS is revoked)`.

Re-arm the trap any time with `python setup_decoy.py`. Stop with `Ctrl+C` in terminals 1 and 2.

---

## Part 2: Deploy to Azure

### Cost (Azure for Students credits)

| Resource | Expected cost |
|---|---|
| 2 storage accounts (Standard LRS) | a few rupees/month |
| Log Analytics (0.1 GB/day cap, 30-day retention) | free tier (first 5 GB/month) |
| Function App (Consumption / Flex) | free grant covers this |
| Application Insights | free tier |
| Log alert rule (5-minute frequency) | ≈ US$1.50/month while deployed |
| Action Group webhook | free tier |

Before deploying: Portal → **Cost Management → Budgets** → create a US$5 budget with an email alert. Run `bash deploy/cleanup.sh` when you're done. Don't enable Microsoft Defender plans or Sentinel; this project doesn't need them.

### 1. Log in and configure

```bash
az login
```

Edit `deploy/config.env`: set `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_FROM`, `ALERT_TO` (same Gmail App Password as above). Leave the rest as is.

### 2. Deploy

With the virtual environment active:

```bash
bash deploy/deploy.sh
```

It takes about 10 minutes and creates, in order: resource group → decoy + function storage accounts → decoy container, `credentials.json`, stored access policy and SAS (`bait/leaked-azure.env`) → Log Analytics → blob diagnostic logs → Function App with managed identity → role assignment (decoy container only) → app settings → code publish → Action Group webhook → alert rule.

✅ Expected: a final `CloudSentinel deployed` box. Re-running the script is safe; it reuses what exists.

### 3. Cloud test

```bash
python simulate_attacker.py --bait bait/leaked-azure.env
```

- Prints `ACCESS GRANTED`. Within **5–15 minutes** (log delivery plus the 5-minute alert schedule) you get the **SAS HONEYTOKEN TRIGGERED** email, with your real IP and city.
- Run the same command again: `BLOCKED - HTTP 403`. The Function revoked it.
- Evidence in the Portal:
  - Log Analytics workspace `honeytoken-logs` → Logs → `StorageBlobLogs | order by TimeGenerated desc`.
  - Function App → **Monitor** shows each invocation.
  - Monitor → **Alerts** shows the fired alerts.

To re-arm in Azure, run `bash deploy/deploy.sh` again. It re-creates the policy and SAS, and its own setup writes will send one *BLOB HONEYTOKEN* email from your IP, which is expected.

### 4. Remove everything

```bash
bash deploy/cleanup.sh
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `RequestDisallowedByAzure` during deploy | Azure for Students restricts regions. Change `LOCATION` in `deploy/config.env` (try `southindia`, `eastus`, `westeurope`) and re-run. |
| Function App creation fails on the consumption plan | Set `PLAN="flex"` in `deploy/config.env` and re-run. |
| `py: command not found` | Use `python -m venv .venv` instead (your `python --version` must show 3.12). |
| `func start` shows `No job functions found` | Activate the venv (`source .venv/Scripts/activate`) and check you're using Python 3.12. |
| Azurite error about API version | Start it with `--skipApiVersionCheck` (as shown above). |
| `simulate_attacker.py` connection refused (local) | Azurite isn't running (terminal 1). |
| `SMTPAuthenticationError` | Use a Gmail **App Password**, not your normal password; 2-Step Verification must be on. |
| No email in Azure after 15 min | Check in order: `StorageBlobLogs` has rows → Monitor → Alerts shows a fired alert → Function App → Monitor shows an invocation and its log. |
| `"emailed": false` locally | SMTP fields in `local.settings.json` are empty, so the alert was printed instead. |

---

## Design notes

- **Why a SAS token instead of an Entra ID app secret?** It's the closest match to an IAM access key, but alerting on Entra ID service-principal sign-ins needs an Entra ID P1/P2 licence. Every use of a SAS is recorded in the free blob logs.
- **Why the stored access policy?** Deleting it revokes the leaked SAS instantly without rotating the storage account keys.
- **Detection condition:** the decoy container in `ObjectKey`, plus `AuthenticationType`. StorageBlobLogs has no documented column for the SAS stored-access-policy ID, so the policy ID is used only for revocation, never for detection.
- **Latency:** about 5–15 minutes, versus about 1 minute on AWS. Azure blob logs and log alert rules are batched.
- **Self-alert prevention:** the Function's own `SetContainerACL`/`GetContainerACL` calls are excluded in both the KQL query and `detector.py`.
- **Least privilege:** the Function's identity has *Storage Blob Data Owner* on the decoy container only, the minimum built-in role for Set Container ACL.
- **Naming for real use (from the original author):** obvious names like `honey-leaked-credentials` are for readability. For production, pick names that look real (`backup-svc-prod`) by setting `HONEY_CONTAINER` / `SAS_POLICY_ID`, and plant the bait where real credentials leak (a stale `.env`, an old branch, a Docker image).

## License

MIT. Original work © 2026 guigoldenboy; Azure migration added in this repository. See `LICENSE`.
