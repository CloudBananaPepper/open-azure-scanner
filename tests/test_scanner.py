from types import SimpleNamespace
import pytest
from open_azure_scanner.scanner import find_orphaned_snapshots, find_unassigned_public_ips, find_unattached_disks, run_scan


def test_find_unattached_managed_disks_only():
    findings = find_unattached_disks([
        SimpleNamespace(id="/disk/idle", name="idle", disk_state="Unattached", managed_by=None, location="eastus"),
        SimpleNamespace(id="/disk/used", name="used", disk_state="Attached", managed_by="/vm/1", location="eastus"),
    ])
    assert len(findings) == 1
    assert findings[0]["resource_id"] == "/disk/idle"
    assert findings[0]["estimated_monthly_savings"] is None


def test_find_unassigned_public_ips_only():
    findings = find_unassigned_public_ips([
        SimpleNamespace(id="/ip/free", name="free", ip_configuration=None, location="westus", ip_address="203.0.113.1"),
        SimpleNamespace(id="/ip/used", name="used", ip_configuration=object(), location="westus", ip_address="203.0.113.2"),
    ])
    assert [item["resource_name"] for item in findings] == ["free"]


def test_find_orphaned_snapshots_only():
    findings = find_orphaned_snapshots(
        [SimpleNamespace(id="/snapshot/old", name="old", creation_data=SimpleNamespace(source_resource_id="/disk/deleted")),
         SimpleNamespace(id="/snapshot/current", name="current", creation_data=SimpleNamespace(source_resource_id="/disk/active"))],
        [SimpleNamespace(id="/disk/active")],
    )
    assert [item["resource_name"] for item in findings] == ["old"]


def test_run_scan_uses_subscription_scoped_readers():
    compute = SimpleNamespace(disks=SimpleNamespace(list=lambda: [SimpleNamespace(id="/disk/1", name="one", disk_state="Unattached", managed_by=None, location="eastus")]))
    network = SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: []))
    findings = run_scan("sub-123", compute_client=compute, network_client=network)
    assert findings[0]["scope"] == {"subscription_id": "sub-123"}
    assert findings[0]["scanned_at"]


def test_run_scan_requires_subscription():
    with pytest.raises(ValueError, match="AZURE_SUBSCRIPTION_ID"):
        run_scan("")
