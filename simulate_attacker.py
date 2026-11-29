"""
Play the attacker: use the leaked decoy SAS exactly as someone who found it would.

Azure port of the original README "Testing" section
(`aws ec2 describe-instances` with the honeytoken keys / `aws s3 cp` from the
honey bucket).

  python simulate_attacker.py                              # local (Azurite)
  python simulate_attacker.py --bait bait/leaked-azure.env  # Azure

Before revocation: lists the container and reads credentials.json.
After revocation:  the same SAS gets HTTP 403 AuthorizationFailure.
"""

import argparse
import sys
from pathlib import Path

from azure.core.exceptions import HttpResponseError
from azure.storage.blob import ContainerClient

ROOT = Path(__file__).resolve().parent


def read_sas_url(bait_file: Path) -> str:
    for line in bait_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("AZURE_BACKUP_CONTAINER_SAS_URL="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"no AZURE_BACKUP_CONTAINER_SAS_URL in {bait_file}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Use the leaked decoy SAS")
    parser.add_argument("--bait", default="bait/leaked.env")
    args = parser.parse_args()

    bait = (ROOT / args.bait).resolve()
    if not bait.exists():
        raise SystemExit(f"{bait} not found - run setup_decoy.py first")

    client = ContainerClient.from_container_url(read_sas_url(bait))
    try:
        names = [b.name for b in client.list_blobs()]
        print(f"[!] ACCESS GRANTED - listed container '{client.container_name}': {names}")
        data = client.download_blob("credentials.json").readall().decode("utf-8")
        print(f"[!] ACCESS GRANTED - read credentials.json: {data.strip()}")
        return 0
    except HttpResponseError as exc:
        code = getattr(exc.error_code, "value", exc.error_code)
        print(f"[x] BLOCKED - HTTP {exc.status_code} {code} (leaked SAS is revoked)")
        return 1


if __name__ == "__main__":
    sys.exit(main())
