"""
Automated threat response: revoke the leaked decoy SAS.

The decoy SAS is bound to a stored access policy on the honey container.
Deleting that policy invalidates every SAS issued against it immediately,
without touching the storage account keys.

Auth: STORAGE_CONNECTION_STRING (Azurite locally) or, in Azure,
STORAGE_ACCOUNT_URL + the Function's managed identity.
"""

import os

from azure.storage.blob import BlobServiceClient


def _service_client() -> BlobServiceClient:
    conn = os.environ.get("STORAGE_CONNECTION_STRING")
    if conn:
        return BlobServiceClient.from_connection_string(conn)
    account_url = os.environ.get("STORAGE_ACCOUNT_URL")
    if not account_url:
        raise RuntimeError("set STORAGE_CONNECTION_STRING or STORAGE_ACCOUNT_URL")
    from azure.identity import DefaultAzureCredential

    return BlobServiceClient(account_url, credential=DefaultAzureCredential())


def revoke_sas_policy(container_client=None) -> str:
    """Remove the honeytoken stored access policy. Returns a status string."""
    container = os.environ.get("HONEY_CONTAINER", "honey-leaked-credentials")
    policy_id = os.environ.get("SAS_POLICY_ID", "honeytoken-backup-svc")
    if container_client is None:
        container_client = _service_client().get_container_client(container)

    current = container_client.get_container_access_policy()
    identifiers = current.get("signed_identifiers") or []
    remaining = {si.id: si.access_policy for si in identifiers if si.id != policy_id}

    if len(remaining) == len(identifiers):
        return f"stored access policy '{policy_id}' already revoked"

    container_client.set_container_access_policy(
        signed_identifiers=remaining,
        public_access=current.get("public_access"),
    )
    return f"stored access policy '{policy_id}' deleted - leaked SAS revoked"
