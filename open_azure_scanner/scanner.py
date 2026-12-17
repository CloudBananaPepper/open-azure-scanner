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


def find_orphaned_snapshots(snapshots: Iterable[Any], disks: Iterable[Any]) -> list[dict[str, Any]]:
    disk_ids = {str(getattr(disk, "id", "")).casefold() for disk in disks}
    findings = []
    for snapshot in snapshots:
        source = getattr(getattr(snapshot, "creation_data", None), "source_resource_id", None)
        if not source or str(source).casefold() in disk_ids:
            continue
        resource_id = getattr(snapshot, "id", None) or getattr(snapshot, "name", "unknown")
        findings.append({"finding_key": f"azure:snapshot:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(snapshot, "name", None) or resource_id, "resource_type": "DiskSnapshot",
            "reason": "Snapshot source disk no longer exists.", "location": getattr(snapshot, "location", None),
            "estimated_monthly_savings": None, "evidence": {"source_resource_id": source}})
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
    disks = list(compute_client.disks.list())
    findings = find_unattached_disks(disks)
    findings.extend(find_unassigned_public_ips(network_client.public_ip_addresses.list_all()))
    snapshot_reader = getattr(getattr(compute_client, "snapshots", None), "list", None)
    if snapshot_reader:
        findings.extend(find_orphaned_snapshots(snapshot_reader(), disks))
    scanned_at = datetime.now(timezone.utc).isoformat()
    for finding in findings:
        finding["scanned_at"] = scanned_at
        finding["scope"] = {"subscription_id": subscription_id}
    return findings
