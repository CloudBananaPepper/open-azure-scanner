"""Read-only Azure resource inventory checks."""
from __future__ import annotations
import os
from datetime import datetime, timezone
from typing import Any, Iterable


def find_unattached_disks(disks: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for disk in disks:
        state = getattr(disk, "disk_state", None)
        state = getattr(state, "value", state)
        if str(state or "").casefold() != "unattached" or getattr(disk, "managed_by", None):
            continue
        resource_id = getattr(disk, "id", None) or getattr(disk, "name", "unknown")
        findings.append({"finding_key": f"azure:managed-disk:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(disk, "name", None) or resource_id, "resource_type": "ManagedDisk",
            "reason": "Managed disk is unattached.", "location": getattr(disk, "location", None),
            "estimated_monthly_savings": None, "evidence": {"disk_state": str(state)}})
    return findings


def find_unassigned_public_ips(addresses: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for address in addresses:
        if getattr(address, "ip_configuration", None) is not None:
            continue
        resource_id = getattr(address, "id", None) or getattr(address, "name", "unknown")
        findings.append({"finding_key": f"azure:public-ip:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(address, "name", None) or resource_id, "resource_type": "PublicIPAddress",
            "reason": "Public IP address has no IP configuration.", "location": getattr(address, "location", None),
            "estimated_monthly_savings": None, "evidence": {"ip_address": getattr(address, "ip_address", None),
            "allocation_method": getattr(address, "public_ip_allocation_method", None)}})
    return findings


def run_scan(subscription_id: str | None = None, *, credential: Any = None, compute_client: Any = None,
             network_client: Any = None) -> list[dict[str, Any]]:
    """Run read-only checks for one Azure subscription."""
    subscription_id = (subscription_id or os.getenv("AZURE_SUBSCRIPTION_ID", "")).strip()
    if not subscription_id:
        raise ValueError("Set AZURE_SUBSCRIPTION_ID or pass --subscription-id.")
    if compute_client is None or network_client is None:
        if credential is None:
            from azure.identity import DefaultAzureCredential
            credential = DefaultAzureCredential()
        if compute_client is None:
            from azure.mgmt.compute import ComputeManagementClient
            compute_client = ComputeManagementClient(credential, subscription_id)
        if network_client is None:
            from azure.mgmt.network import NetworkManagementClient
            network_client = NetworkManagementClient(credential, subscription_id)
    findings = find_unattached_disks(compute_client.disks.list())
    findings.extend(find_unassigned_public_ips(network_client.public_ip_addresses.list_all()))
    scanned_at = datetime.now(timezone.utc).isoformat()
    for finding in findings:
        finding["scanned_at"] = scanned_at
        finding["scope"] = {"subscription_id": subscription_id}
    return findings
