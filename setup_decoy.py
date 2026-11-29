"""
Create (or reset) the honeytoken decoy.  Azure port of the original README
steps 1 and 2:

  AWS original                          Azure (this project)
  S3 bucket honey-leaked-credentials -> Blob container honey-leaked-credentials
  credentials.json                   -> the same decoy/credentials.json
  IAM user + access key (the bait)   -> container SAS bound to the stored access
                                        policy 'honeytoken-backup-svc' (read+list)

Connection string comes from STORAGE_CONNECTION_STRING (env var), else from
local.settings.json, else the Azurite default.

  python setup_decoy.py                                  # local / Azurite
  python setup_decoy.py --bait bait/leaked-azure.env    # used by deploy.sh

Running it again re-creates the policy (undoing a revocation) and issues a new SAS.
"""

import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from azure.core.exceptions import ResourceExistsError
from azure.storage.blob import (
    AccessPolicy,
    BlobServiceClient,
    ContainerSasPermissions,
    generate_container_sas,
)

ROOT = Path(__file__).resolve().parent
AZURITE = (
    "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
    "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
    "BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"
)


def load_settings():
    values = {}
    settings = ROOT / "local.settings.json"
    if settings.exists():
        values = json.loads(settings.read_text(encoding="utf-8")).get("Values", {})

    def get(key, default):
        return os.environ.get(key) or values.get(key) or default

    return (
        get("STORAGE_CONNECTION_STRING", AZURITE),
        get("HONEY_CONTAINER", "honey-leaked-credentials"),
        get("SAS_POLICY_ID", "honeytoken-backup-svc"),
    )


def main():
    parser = argparse.ArgumentParser(description="Create the CloudSentinel decoy")
    parser.add_argument("--bait", default="bait/leaked.env",
                        help="where to write the decoy SAS (default: bait/leaked.env)")
    parser.add_argument("--days", type=int, default=365, help="SAS policy lifetime in days")
    args = parser.parse_args()

    conn, container_name, policy_id = load_settings()
    service = BlobServiceClient.from_connection_string(conn)
    container = service.get_container_client(container_name)

    try:
        container.create_container()  # private container, no public access
        print(f"[+] created container '{container_name}' on account '{service.account_name}'")
    except ResourceExistsError:
        print(f"[=] container '{container_name}' already exists on '{service.account_name}'")

    decoy = ROOT / "decoy" / "credentials.json"
    container.upload_blob("credentials.json", decoy.read_bytes(), overwrite=True)
    print("[+] uploaded decoy credentials.json")

    now = datetime.now(timezone.utc)
    expiry = now + timedelta(days=args.days)
    policy = AccessPolicy(
        permission=ContainerSasPermissions(read=True, list=True),
        start=now - timedelta(minutes=5),
        expiry=expiry,
    )
    container.set_container_access_policy(signed_identifiers={policy_id: policy})
    print(f"[+] stored access policy '{policy_id}' set (read+list, expires {expiry:%Y-%m-%d})")

    sas = generate_container_sas(
        account_name=service.account_name,
        container_name=container_name,
        account_key=service.credential.account_key,
        policy_id=policy_id,
    )
    sas_url = f"{container.url}?{sas}"

    bait = (ROOT / args.bait).resolve()
    bait.parent.mkdir(parents=True, exist_ok=True)
    bait.write_text(
        "# Leaked backup-service credential (CloudSentinel honeytoken - this is the bait)\n"
        f"AZURE_BACKUP_CONTAINER_SAS_URL={sas_url}\n",
        encoding="utf-8",
    )
    print(f"[+] decoy SAS written to {bait.relative_to(ROOT)}")
    print("    Plant this credential where an attacker would look. Never use it yourself.")


if __name__ == "__main__":
    main()
