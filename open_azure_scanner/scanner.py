"""Read-only Azure resource inventory checks."""
from __future__ import annotations
import os
import re
from datetime import datetime, timezone, timedelta
from typing import Any, Iterable
from urllib.parse import urlsplit



class ScanFindings(list):
    """Findings from a scan, including non-fatal service errors."""

    def __init__(self, values=(), *, errors=None):
        super().__init__(values)
        self.errors = list(errors or [])


def _collect(findings, errors, label, operation):
    try:
        findings.extend(operation())
        return True
    except Exception as exc:
        errors.append(f"{label}: {exc}")
        return False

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
    snapshot_list = list(snapshots)
    source_ids = {str(getattr(disk, "id", "")).casefold() for disk in disks}
    source_ids.update(str(getattr(snapshot, "id", "")).casefold() for snapshot in snapshot_list)
    findings = []
    for snapshot in snapshot_list:
        source = getattr(getattr(snapshot, "creation_data", None), "source_resource_id", None)
        if not source or str(source).casefold() in source_ids:
            continue
        resource_id = getattr(snapshot, "id", None) or getattr(snapshot, "name", "unknown")
        findings.append({"finding_key": f"azure:snapshot:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(snapshot, "name", None) or resource_id, "resource_type": "DiskSnapshot",
            "reason": "Snapshot source disk no longer exists.", "location": getattr(snapshot, "location", None),
            "estimated_monthly_savings": None, "evidence": {"source_resource_id": source}})
    return findings


def find_stale_snapshots(snapshots: Iterable[Any], *, older_than_days: int = 90, now: datetime | None = None) -> list[dict[str, Any]]:
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=older_than_days)
    findings = []
    for snapshot in snapshots:
        created = getattr(snapshot, "time_created", None)
        if not isinstance(created, datetime):
            continue
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created > cutoff:
            continue
        resource_id = getattr(snapshot, "id", None) or getattr(snapshot, "name", "unknown")
        findings.append({"finding_key": f"azure:stale-snapshot:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(snapshot, "name", None) or resource_id, "resource_type": "DiskSnapshot",
            "reason": f"Snapshot is at least {older_than_days} days old; confirm its retention requirement.",
            "location": getattr(snapshot, "location", None), "estimated_monthly_savings": None,
            "evidence": {"time_created": created.isoformat(), "age_days": (cutoff - created).days + older_than_days}})
    return findings


def find_unattached_network_interfaces(interfaces: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for interface in interfaces:
        if getattr(interface, "virtual_machine", None) is not None:
            continue
        resource_id = getattr(interface, "id", None) or getattr(interface, "name", "unknown")
        findings.append({"finding_key": f"azure:network-interface:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(interface, "name", None) or resource_id, "resource_type": "NetworkInterface",
            "reason": "Network interface is not attached to a virtual machine.", "location": getattr(interface, "location", None),
            "estimated_monthly_savings": None, "evidence": {"ip_configurations": len(getattr(interface, "ip_configurations", None) or [])}})
    return findings


def find_unassociated_network_security_groups(groups: Iterable[Any], interfaces: Iterable[Any]) -> list[dict[str, Any]]:
    attached = set()
    for interface in interfaces:
        group = getattr(interface, "network_security_group", None)
        if getattr(group, "id", None):
            attached.add(group.id.casefold())
        for config in getattr(interface, "ip_configurations", None) or []:
            subnet_group = getattr(getattr(config, "subnet", None), "network_security_group", None)
            if getattr(subnet_group, "id", None):
                attached.add(subnet_group.id.casefold())
    findings = []
    for group in groups:
        resource_id = getattr(group, "id", None) or getattr(group, "name", "unknown")
        if resource_id.casefold() in attached or getattr(group, "network_interfaces", None) or getattr(group, "subnets", None):
            continue
        findings.append({"finding_key": f"azure:network-security-group:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(group, "name", None) or resource_id, "resource_type": "NetworkSecurityGroup",
            "reason": "Network security group is not associated with a network interface or subnet.",
            "location": getattr(group, "location", None), "estimated_monthly_savings": None,
            "evidence": {"security_rules": len(getattr(group, "security_rules", None) or [])}})
    return findings


def find_empty_paid_app_service_plans(plans: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for plan in plans:
        properties = getattr(plan, "properties", None)
        sites = getattr(properties, "number_of_sites", getattr(plan, "number_of_sites", None))
        sku = getattr(plan, "sku", None)
        tier = str(getattr(sku, "tier", "") or "").casefold()
        name = str(getattr(sku, "name", "") or "").casefold()
        if sites != 0 or tier in {"free", "shared"} or name.startswith(("f1", "d1")):
            continue
        resource_id = getattr(plan, "id", None) or getattr(plan, "name", "unknown")
        findings.append({"finding_key": f"azure:app-service-plan:{resource_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": getattr(plan, "name", None) or resource_id, "resource_type": "AppServicePlan",
            "reason": "Paid App Service plan has no apps assigned.", "location": getattr(plan, "location", None),
            "estimated_monthly_savings": None, "evidence": {"number_of_sites": sites,
            "sku_name": getattr(sku, "name", None), "sku_tier": getattr(sku, "tier", None)}})
    return findings


def find_idle_eventgrid_topics(topics, metrics_client, lookback_days=30):
    findings=[]
    for topic in topics:
        rid=getattr(topic,'id',None); name=getattr(topic,'name',None)
        if not rid or not name: continue
        is_domain_topic='/domains/' in rid.lower() and '/topics/' in rid.lower()
        query_id=rid.rsplit('/topics/',1)[0] if is_domain_topic else rid
        result=metrics_client.query_resource(query_id,['PublishSuccessCount'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Total'])
        values=[]
        for metric in (getattr(result,'metrics',None) or []):
            for series in (getattr(metric,'timeseries',None) or []):
                if is_domain_topic:
                    dimensions=getattr(series,'metadata_values',None) or getattr(series,'metadatavalues',None) or []
                    matches=False
                    for dimension in dimensions:
                        dimension_name=getattr(getattr(dimension,'name',None),'value',None) or getattr(dimension,'name',None)
                        dimension_value=getattr(dimension,'value',None)
                        if str(dimension_name).lower()=='topic' and str(dimension_value).lower()==name.lower():
                            matches=True
                    if not matches: continue
                values.extend(point.total for point in (getattr(series,'data',None) or []) if getattr(point,'total',None) is not None)
        if len(values)>=lookback_days and all(float(value)==0 for value in values):
            kind='EventGridDomainTopic' if is_domain_topic else 'EventGridTopic'
            findings.append({'finding_key':f'azure:idle-eventgrid-topic:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':kind,'reason':f'Azure Monitor reported no successful publishes for {lookback_days} days; review whether this topic is still needed.','location':getattr(topic,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'publish_success_count':0,'datapoints':len(values)}})
    return findings


def find_idle_servicebus_entities(namespaces, servicebus_client, metrics_client, lookback_days=30):
    findings=[]
    def metric_total(namespace_id, name, metric_name):
        result=metrics_client.query_resource(namespace_id,[metric_name],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Total'],filter=f"EntityName eq '{name}'")
        vals=[point.total for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'total',None) is not None]
        return sum(float(v) for v in vals) if len(vals)>=lookback_days else None
    for namespace in namespaces:
        rid=getattr(namespace,'id',None); name=getattr(namespace,'name',None)
        if not rid or not name: continue
        parts=rid.split('/')
        try: group=parts[parts.index('resourceGroups')+1]
        except (ValueError,IndexError): continue
        queues=servicebus_client.queues.list_by_namespace(resource_group_name=group,namespace_name=name)
        topics=servicebus_client.topics.list_by_namespace(resource_group_name=group,namespace_name=name)
        for entity in queues:
            entity_name=getattr(entity,'name',None)
            if not entity_name: continue
            incoming=metric_total(rid,entity_name,'IncomingMessages'); outgoing=metric_total(rid,entity_name,'OutgoingMessages')
            if incoming == 0 and outgoing == 0:
                key=f'{rid}/queues/{entity_name}'
                findings.append({'finding_key':f'azure:idle-servicebus-queue:{key}','provider':'azure','resource_id':key,'resource_name':entity_name,'resource_type':'ServiceBusQueue','reason':f'Azure Monitor reported no incoming or outgoing messages for {lookback_days} days; review whether this queue is still needed.','location':getattr(namespace,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'incoming_messages':0,'outgoing_messages':0}})
        for entity in topics:
            entity_name=getattr(entity,'name',None)
            if not entity_name: continue
            incoming=metric_total(rid,entity_name,'IncomingMessages')
            if incoming == 0:
                key=f'{rid}/topics/{entity_name}'
                findings.append({'finding_key':f'azure:idle-servicebus-topic:{key}','provider':'azure','resource_id':key,'resource_name':entity_name,'resource_type':'ServiceBusTopic','reason':f'Azure Monitor reported no incoming messages for {lookback_days} days; review whether this topic is still needed.','location':getattr(namespace,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'incoming_messages':0}})
    return findings







def find_unused_key_vault_secrets(secret_records, access_rows, lookback_days=90, now=None):
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=lookback_days)
    latest = {}
    for timestamp, request_uri in access_rows:
        if isinstance(timestamp, str):
            try: timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError: continue
        if timestamp and timestamp.tzinfo is None: timestamp = timestamp.replace(tzinfo=timezone.utc)
        parsed = urlsplit(str(request_uri or ""))
        parts = [part for part in parsed.path.split("/") if part]
        if len(parts) >= 2 and parts[0].lower() == "secrets" and timestamp:
            key = (parsed.netloc.lower(), parts[1].lower())
            latest[key] = max(timestamp, latest.get(key, timestamp))
    findings = []
    for record in secret_records:
        key = (str(record["vault_host"]).lower(), str(record["secret_name"]).lower())
        if latest.get(key) and latest[key] >= cutoff: continue
        findings.append({"finding_key": f"azure:unused-key-vault-secret:{record['resource_id']}",
            "provider": "azure", "resource_id": record["resource_id"], "resource_name": record["secret_name"],
            "resource_type": "KeyVaultSecret",
            "reason": f"No successful SecretGet audit event was found in the last {lookback_days} days; review whether this secret is still needed.",
            "location": record.get("location"), "estimated_monthly_savings": None,
            "evidence": {"lookback_days": lookback_days, "audit_event": "SecretGet",
                "audit_logs_required": "Key Vault AuditEvent diagnostic logs must reach the configured Log Analytics workspace."}})
    return findings


def find_low_cpu_virtual_machines(virtual_machines, metrics_client, lookback_days=7, threshold_percent=5):
    findings=[]
    for vm in virtual_machines:
        rid=getattr(vm,'id',None); name=getattr(vm,'name',None)
        if not rid or not name: continue
        result=metrics_client.query_resource(rid,['Percentage CPU'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Average'])
        values=[point.average for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'average',None) is not None]
        if len(values)>=lookback_days and sum(float(value) for value in values)/len(values)<threshold_percent:
            findings.append({'finding_key':f'azure:idle-vm:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'VirtualMachine','reason':f'Azure Monitor reported average CPU below {threshold_percent}% over {lookback_days} days; review whether this VM is oversized or unused.','location':getattr(vm,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'Percentage CPU','average_cpu_percent':sum(float(value) for value in values)/len(values),'datapoints':len(values)}})
    return findings


def find_inactive_log_workspaces(workspaces, metrics_client, lookback_days=30):
    findings=[]
    for workspace in workspaces:
        rid=getattr(workspace,'id',None); name=getattr(workspace,'name',None)
        if not rid or not name: continue
        result=metrics_client.query_resource(rid,['Ingestion Volume'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Count'])
        values=[point.count for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'count',None) is not None]
        if len(values)>=lookback_days and all(float(value)==0 for value in values):
            findings.append({'finding_key':f'azure:inactive-log-workspace:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'LogAnalyticsWorkspace','reason':f'Azure Monitor reported zero ingested records for {lookback_days} days; review whether this workspace is still needed.','location':getattr(workspace,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'Ingestion Volume','ingested_records':0,'datapoints':len(values)}})
    return findings


def find_idle_redis_caches(caches, metrics_client, lookback_days=7):
    findings=[]
    for cache in caches:
        rid=getattr(cache,'id',None); name=getattr(cache,'name',None)
        if not rid or not name: continue
        result=metrics_client.query_resource(rid,['connectedclients'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Average'])
        values=[point.average for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'average',None) is not None]
        if len(values)>=lookback_days and all(float(value)<1 for value in values):
            findings.append({'finding_key':f'azure:idle-redis-cache:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'RedisCache','reason':f'Azure Monitor reported fewer than one average connected client for {lookback_days} days; review whether this cache is still needed.','location':getattr(cache,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'connectedclients','average_connected_clients':max(float(v) for v in values)}})
    return findings


def find_idle_managed_redis_clusters(clusters, metrics_client, lookback_days=7):
    findings=[]
    for cluster in clusters:
        rid=getattr(cluster,'id',None); name=getattr(cluster,'name',None)
        if not rid or not name: continue
        result=metrics_client.query_resource(rid,['connectedclients'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Maximum'])
        values=[point.maximum for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'maximum',None) is not None]
        if len(values)>=lookback_days and all(float(value)<1 for value in values):
            findings.append({'finding_key':f'azure:idle-managed-redis:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'ManagedRedis','reason':f'Azure Monitor reported fewer than one maximum connected client for {lookback_days} days; review whether this cluster is still needed.','location':getattr(cluster,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'connectedclients','maximum_connected_clients':max(float(v) for v in values)}})
    return findings


def find_idle_cosmos_accounts(accounts, metrics_client, lookback_days=30):
    findings=[]
    for account in accounts:
        rid=getattr(account,'id',None); name=getattr(account,'name',None)
        if not rid or not name: continue
        result=metrics_client.query_resource(rid,['TotalRequestUnits'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Total'])
        values=[point.total for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'total',None) is not None]
        if len(values)>=lookback_days and all(float(value)==0 for value in values):
            findings.append({'finding_key':f'azure:idle-cosmos-account:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'CosmosDBAccount','reason':f'Azure Monitor reported zero TotalRequestUnits for {lookback_days} days; review whether this account is still needed.','location':getattr(account,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'TotalRequestUnits','total_request_units':0,'datapoints':len(values)}})
    return findings

def find_idle_network_resources(load_balancers, nat_gateways, metrics_client, lookback_days=7):
    findings=[]
    for resource, resource_type, metric_name, label in [
        *((item,'LoadBalancer','ByteCount','load-balancer') for item in load_balancers),
        *((item,'NatGateway','ByteCount','nat-gateway') for item in nat_gateways),
    ]:
        rid=getattr(resource,'id',None); name=getattr(resource,'name',None)
        if not rid or not name: continue
        result=metrics_client.query_resource(rid,[metric_name],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Total'])
        values=[point.total for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'total',None) is not None]
        if len(values)>=lookback_days and all(float(value)==0 for value in values):
            findings.append({'finding_key':f'azure:idle-{label}:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':resource_type,'reason':f'Azure Monitor reported zero bytes processed for {lookback_days} days; review whether this resource is still needed.','location':getattr(resource,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':metric_name,'bytes_processed':0,'datapoints':len(values)}})
    return findings


def find_idle_sql_databases(servers, sql_client, metrics_client, lookback_days=30):
    findings=[]
    for server in servers:
        server_id=getattr(server,'id',None); server_name=getattr(server,'name',None)
        if not server_id or not server_name: continue
        parts=server_id.split('/')
        try: group=parts[parts.index('resourceGroups')+1]
        except (ValueError,IndexError): continue
        for database in sql_client.databases.list_by_server(group,server_name):
            rid=getattr(database,'id',None); name=getattr(database,'name',None)
            if not rid or not name or name.lower() == 'master': continue
            result=metrics_client.query_resource(rid,['connection_successful'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Total'])
            values=[point.total for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'total',None) is not None]
            if len(values)>=lookback_days and all(float(value)==0 for value in values):
                findings.append({'finding_key':f'azure:idle-sql-database:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'SqlDatabase','reason':f'Azure Monitor reported no successful connections for {lookback_days} days; review whether this database is still needed.','location':getattr(server,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'connection_successful','successful_connections':0,'datapoints':len(values)}})
    return findings



def find_idle_sql_managed_instances(instances, metrics_client, lookback_days=30):
    findings=[]
    for instance in instances:
        rid=getattr(instance,'id',None); name=getattr(instance,'name',None)
        if not rid or not name: continue
        values_by_metric={}
        for metric_name in ('avg_workers_percent','io_requests'):
            result=metrics_client.query_resource(rid,[metric_name],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Maximum'])
            values_by_metric[metric_name]=[point.maximum for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'maximum',None) is not None]
        if all(len(v)>=lookback_days for v in values_by_metric.values()) and all(float(x)==0 for v in values_by_metric.values() for x in v):
            findings.append({'finding_key':f'azure:idle-sql-managed-instance:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'SqlManagedInstance','reason':f'Azure Monitor reported zero daily maximum worker utilization and I/O requests for {lookback_days} days; review whether this instance is still needed.','location':getattr(instance,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metrics':list(values_by_metric),'maximum_workers_percent':0,'maximum_io_requests':0}})
    return findings


def find_idle_flexible_database_servers(servers, metrics_client, engine, lookback_days=30):
    findings=[]
    resource_type={'postgresql':'PostgreSQLFlexibleServer','mysql':'MySQLFlexibleServer'}[engine]
    for server in servers:
        rid=getattr(server,'id',None); name=getattr(server,'name',None)
        if not rid or not name: continue
        result=metrics_client.query_resource(rid,['active_connections'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Maximum'])
        values=[point.maximum for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'maximum',None) is not None]
        if len(values)>=lookback_days and all(float(value)==0 for value in values):
            findings.append({'finding_key':f'azure:idle-{engine}-flexible-server:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':resource_type,'reason':f'Azure Monitor reported zero daily maximum active connections for {lookback_days} days; review whether this server is still needed.','location':getattr(server,'location',None),'estimated_monthly_savings':None,'evidence':{'lookback_days':lookback_days,'metric':'active_connections','maximum_active_connections':0,'datapoints':len(values)}})
    return findings



def find_idle_synapse_sql_pools(pools, metrics_client, lookback_days=30):
    findings = []
    for pool in pools:
        resource_id = getattr(pool, "id", None)
        name = getattr(pool, "name", None)
        if not resource_id or not name:
            continue
        result = metrics_client.query_resource(
            resource_id, ["ActiveQueries"],
            timespan=timedelta(days=lookback_days),
            granularity=timedelta(days=1), aggregations=["Total"])
        values = [point.total for metric in (getattr(result, "metrics", None) or [])
                  for series in (getattr(metric, "timeseries", None) or [])
                  for point in (getattr(series, "data", None) or [])
                  if getattr(point, "total", None) is not None]
        if len(values) < lookback_days or any(float(value) != 0 for value in values):
            continue
        findings.append({
            "finding_key": f"azure:idle-synapse-sql-pool:{resource_id}",
            "provider": "azure", "resource_id": resource_id,
            "resource_name": name, "resource_type": "SynapseSqlPool",
            "reason": f"Azure Monitor reported no active queries for {lookback_days} days; review whether this dedicated SQL pool is still needed.",
            "location": getattr(pool, "location", None),
            "estimated_monthly_savings": None,
            "evidence": {"lookback_days": lookback_days,
                         "metric": "ActiveQueries", "active_queries": 0,
                         "datapoints": len(values)},
        })
    return findings


def find_empty_blob_containers(accounts, blob_service_factory):
    findings=[]
    for account in accounts:
        endpoint=getattr(getattr(account,'primary_endpoints',None),'blob',None)
        if not endpoint: continue
        service=blob_service_factory(endpoint)
        containers=list(service.list_containers())
        account_id=getattr(account,'id',None) or getattr(account,'name','unknown')
        if not containers:
            findings.append({'finding_key':f'azure:empty-storage-account:{account_id}','provider':'azure','resource_id':account_id,'resource_name':getattr(account,'name',None) or account_id,'resource_type':'StorageAccount','reason':'Blob Storage account contains no containers; review whether it is still needed.','location':getattr(account,'location',None),'estimated_monthly_savings':None,'evidence':{'container_count':0,'blob_count':0}})
            continue
        for container in containers:
            name=getattr(container,'name',None); client=service.get_container_client(name)
            if next(iter(client.list_blobs()),None) is not None: continue
            rid=f'{account_id}/blobServices/default/containers/{name}'
            findings.append({'finding_key':f'azure:empty-container:{rid}','provider':'azure','resource_id':rid,'resource_name':name,'resource_type':'BlobContainer','reason':'Blob container contains no blobs; review whether it is still needed.','location':getattr(account,'location',None),'estimated_monthly_savings':None,'evidence':{'blob_count':0}})
    return findings


def find_inactive_function_apps(apps, metrics_client, lookback_days=30):
    out=[]
    for app in apps:
        if 'functionapp' not in str(getattr(app,'kind','') or '').casefold(): continue
        rid=getattr(app,'id',None)
        if not rid: continue
        result=metrics_client.query_resource(rid,['FunctionExecutionCount'],timespan=timedelta(days=lookback_days),granularity=timedelta(days=1),aggregations=['Total'])
        values=[point.total for metric in (getattr(result,'metrics',None) or []) for series in (getattr(metric,'timeseries',None) or []) for point in (getattr(series,'data',None) or []) if getattr(point,'total',None) is not None]
        if len(values)>=lookback_days and all(float(value)==0 for value in values):
            out.append({'finding_key':f'azure:inactive-function-app:{rid}','provider':'azure','resource_id':rid,'resource_name':getattr(app,'name',None) or rid,'resource_type':'FunctionApp','reason':f'Azure reported zero function executions for {lookback_days} days.','location':getattr(app,'location',None),'estimated_monthly_savings':None,'evidence':{'metric':'FunctionExecutionCount','lookback_days':lookback_days,'datapoints':len(values),'execution_count':0}})
    return out



def cost_forecast_period(today=None, horizon_days=None):
    today = today or datetime.now(timezone.utc).date()
    start = today.replace(day=1)
    if horizon_days is None:
        end = today.replace(day=28) + timedelta(days=4)
        end = end.replace(day=1) - timedelta(days=1)
    else:
        horizon_days = int(horizon_days)
        if not 1 <= horizon_days <= 365:
            raise ValueError("COST_FORECAST_HORIZON_DAYS must be between 1 and 365.")
        end = today + timedelta(days=horizon_days)
    return start, end

def find_cost_forecasts(result: Any, subscription_id: str, start_date: str, end_date: str) -> list[dict[str, Any]]:
    columns = getattr(result, "columns", None) or []
    names = [getattr(column, "name", None) if not isinstance(column, dict) else column.get("name") for column in columns]
    indexes = {name: index for index, name in enumerate(names) if name}
    values = {}
    month_end = (datetime.fromisoformat(start_date).date().replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
    for row in getattr(result, "rows", None) or []:
        cost = float(row[indexes.get("PreTaxCost", 0)] or 0)
        status = str(row[indexes.get("CostStatus", 2)] or "Forecast").casefold()
        currency_index = indexes.get("Currency")
        currency = row[currency_index] if currency_index is not None and currency_index < len(row) else "unknown"
        bucket = values.setdefault(currency, {"forecast": 0.0, "actual": 0.0, "total": 0.0, "month_total": 0.0, "month_dates_complete": True})
        bucket["total"] += cost
        bucket["forecast" if status == "forecast" else "actual"] += cost
        date_index = indexes.get("UsageDate")
        if date_index is None or date_index >= len(row) or row[date_index] is None:
            bucket["month_dates_complete"] = False
        else:
            raw_date = str(row[date_index])
            usage_date = (datetime.strptime(raw_date[:8], "%Y%m%d") if raw_date[:8].isdigit()
                          else datetime.fromisoformat(raw_date[:10])).date()
            if usage_date <= month_end:
                bucket["month_total"] += cost
    findings = []
    for currency, amounts in values.items():
        resource_id = f"subscriptions/{subscription_id}/forecast/{start_date}"
        month_total = None
        if end_date >= month_end.isoformat():
            if amounts["month_dates_complete"]:
                month_total = round(amounts["month_total"], 2)
            elif end_date == month_end.isoformat():
                month_total = round(amounts["total"], 2)
        findings.append({"finding_key": f"azure:cost-forecast:{subscription_id}:{start_date}:{currency}",
            "provider": "azure", "resource_id": resource_id, "resource_name": "Azure subscription forecast",
            "resource_type": "CostForecast", "reason": "Azure Cost Management forecast through the configured forecast period end.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"actual_cost_to_date": round(amounts["actual"], 2),
                "forecast_cost": round(amounts["forecast"], 2), "projected_month_total": month_total, "projected_period_total": round(amounts["total"], 2),
                "currency": currency, "period_start": start_date, "period_end": end_date,
                "source": "Azure Cost Management Forecast API",
                "forecast_basis": "azure_cost_management_forecast_api"}})
    return findings



def find_cost_anomalies(result, subscription_id, today=None, minimum_impact=10.0):
    today = today or datetime.now(timezone.utc).date()
    names = [getattr(c, "name", None) for c in (getattr(result, "columns", None) or [])]
    idx = {name: i for i, name in enumerate(names) if name}
    daily = {}
    for row in getattr(result, "rows", None) or []:
        raw = str(row[idx["UsageDate"]])
        day = (datetime.strptime(raw[:8], "%Y%m%d") if raw.isdigit() else datetime.strptime(raw[:10], "%Y-%m-%d")).date()
        service = str(row[idx["ServiceName"]] or "Unknown")
        currency = str(row[idx["Currency"]] or "unknown")
        key = (service, currency, day)
        daily[key] = daily.get(key, 0.0) + float(row[idx["PreTaxCost"]] or 0)
    latest = today - timedelta(days=1)
    findings = []
    for service, currency in {(a, b) for a, b, _ in daily}:
        baseline_days = [latest - timedelta(days=7 * week) for week in range(1, 5)]
        current = daily.get((service, currency, latest), 0.0)
        baseline = sum(daily.get((service, currency, d), 0.0) for d in baseline_days) / 4
        impact = current - baseline
        if impact <= minimum_impact or (baseline > 0 and current < baseline * 2):
            continue
        findings.append({"finding_key": f"azure:cost-anomaly:{subscription_id}:{latest}:{service}:{currency}",
            "provider": "azure", "resource_id": f"subscriptions/{subscription_id}/cost-anomalies/{latest}/{service}",
            "resource_name": service, "resource_type": "Cost_Anomaly",
            "reason": f"Completed-day cost {current:.2f} {currency} exceeded twice the four-week same-weekday baseline {baseline:.2f} {currency}.",
            "location": None, "estimated_monthly_savings": round(impact, 2),
            "evidence": {"daily_cost": round(current, 2), "baseline_cost": round(baseline, 2),
                "impact": round(impact, 2), "currency": currency, "analysis_date": latest.isoformat(),
                "source": "Azure Cost Management daily Actual Cost query"}})
    return findings

def find_service_costs(result: Any, subscription_id: str) -> list[dict[str, Any]]:
    columns = getattr(result, "columns", None) or []
    names = [getattr(column, "name", None) if not isinstance(column, dict) else column.get("name") for column in columns]
    indexes = {name: index for index, name in enumerate(names) if name}
    rows = getattr(result, "rows", None) or []
    findings = []
    for row in rows:
        service_index = indexes.get("ServiceName", 0)
        cost_index = indexes.get("totalCost", len(row) - 1)
        currency_index = indexes.get("Currency")
        service = row[service_index] if service_index < len(row) else "Unknown"
        cost = row[cost_index] if cost_index < len(row) else None
        currency = row[currency_index] if currency_index is not None and currency_index < len(row) else None
        resource_id = f"subscriptions/{subscription_id}/services/{service}"
        findings.append({"finding_key": f"azure:service-cost:{subscription_id}:{service}:{currency or 'unknown'}",
            "provider": "azure", "resource_id": resource_id, "resource_name": str(service),
            "resource_type": "ServiceCost", "reason": "Actual cost by Azure service for the last completed billing month.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"cost": cost, "currency": currency, "period": "TheLastMonth"}})
    return findings


def apply_resource_cost_estimates(findings, result):
    columns = getattr(result, "columns", None) or []
    names = [getattr(column, "name", None) if not isinstance(column, dict) else column.get("name") for column in columns]
    indexes = {name: index for index, name in enumerate(names) if name}
    required = ("ResourceId", "Currency", "totalCost")
    if any(name not in indexes for name in required):
        return
    costs = {}
    for row in getattr(result, "rows", None) or []:
        resource_id = row[indexes["ResourceId"]]
        currency = row[indexes["Currency"]]
        cost = row[indexes["totalCost"]]
        if resource_id and currency and cost is not None:
            costs.setdefault(str(resource_id).casefold(), {}).setdefault(str(currency), 0.0)
            costs[str(resource_id).casefold()][str(currency)] += float(cost)
    for finding in findings:
        if finding.get("resource_type") not in ("ManagedDisk", "DiskSnapshot"):
            continue
        resource_costs = costs.get(str(finding.get("resource_id", "")).casefold(), {})
        if len(resource_costs) != 1:
            continue
        currency, cost = next(iter(resource_costs.items()))
        if cost <= 0:
            continue
        finding["estimated_monthly_savings"] = round(cost, 2)
        finding.setdefault("evidence", {}).update({
            "actual_monthly_cost": round(cost, 2), "cost_currency": currency,
            "cost_period": "TheLastMonth", "cost_source": "Azure Cost Management ActualCost by ResourceId"})


def find_budgets(budgets: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for budget in budgets:
        props = getattr(budget, "properties", None) or budget
        def get(key, default=None):
            return props.get(key, default) if isinstance(props, dict) else getattr(props, key, default)
        budget_id = getattr(budget, "id", None) or getattr(budget, "name", None) or "unknown"
        notifications = get("notifications", {}) or {}
        values = notifications.values() if isinstance(notifications, dict) else notifications
        thresholds = [getattr(n, "threshold", None) for n in values if getattr(n, "enabled", True)]
        current_spend = get("current_spend")
        findings.append({"finding_key": f"azure:budget:{budget_id}", "provider": "azure",
            "resource_id": budget_id, "resource_name": getattr(budget, "name", None) or budget_id,
            "resource_type": "CostBudget", "reason": "Configured Azure cost budget and alert thresholds.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"amount": get("amount"), "time_grain": get("time_grain"), "category": get("category"),
                "current_spend": getattr(current_spend, "amount", None),
                "current_spend_currency": getattr(current_spend, "unit", None),
                "alert_thresholds_percent": sorted(x for x in thresholds if x is not None)}})
    return findings


def find_reservation_utilization(summaries, billing_scope, period_start, period_end):
    groups = {}
    for summary in summaries:
        props = getattr(summary, "properties", None) or summary
        get = props.get if isinstance(props, dict) else lambda key: getattr(props, key, None)
        rid = get("reservation_id") or getattr(summary, "id", None) or "unknown"
        reserved = float(get("reserved_hours") or 0)
        used = float(get("used_hours") or 0)
        utilization = get("avg_utilization_percentage")
        if utilization is None:
            utilization = get("utilized_percentage")
        if utilization is None:
            utilization = used / reserved * 100 if reserved else 0
        group = groups.setdefault(rid, {"values": [], "reserved": 0.0, "used": 0.0,
            "sku": get("sku_name") or "Azure reservation", "order": get("reservation_order_id")})
        group["values"].append(float(utilization or 0))
        group["reserved"] += reserved
        group["used"] += used
    findings = []
    for rid, group in groups.items():
        avg = sum(group["values"]) / len(group["values"])
        findings.append({"finding_key": f"azure:commitment-utilization:{billing_scope}:{rid}:{period_end}",
            "provider": "azure", "resource_id": str(rid), "resource_name": str(group["sku"]),
            "resource_type": "CommitmentUtilization",
            "reason": f"Reservation utilization averaged {avg:.1f}% over the reported daily summaries.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"commitment_type": "Reservation", "reservation_order_id": group["order"],
                "average_utilization_percent": round(avg, 2), "minimum_daily_utilization_percent": round(min(group["values"]), 2),
                "maximum_daily_utilization_percent": round(max(group["values"]), 2),
                "used_hours": round(group["used"], 2), "reserved_hours": round(group["reserved"], 2),
                "period_start": period_start, "period_end": period_end},
            "scope": {"billing_scope": "/" + billing_scope.lstrip("/")}})
    return findings


def find_savings_plan_utilization(summaries, billing_scope, period_start, period_end):
    findings = []
    for summary in summaries:
        props = getattr(summary, "properties", None) or summary
        get = props.get if isinstance(props, dict) else lambda key: getattr(props, key, None)
        benefit_id = get("benefit_id") or getattr(summary, "id", None) or "unknown"
        avg = get("avg_utilization_percentage")
        if avg is None:
            avg = get("utilization_percentage")
        if avg is None:
            continue
        findings.append({"finding_key": f"azure:savings-plan-utilization:{billing_scope}:{benefit_id}:{period_end}",
            "provider": "azure", "resource_id": str(benefit_id),
            "resource_name": str(get("arm_sku_name") or "Azure Savings Plan"),
            "resource_type": "CommitmentUtilization",
            "reason": f"Savings Plan utilization averaged {float(avg):.1f}% over the reported daily summaries.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"commitment_type": "SavingsPlan", "benefit_order_id": get("benefit_order_id"),
                "average_utilization_percent": round(float(avg), 2),
                "minimum_daily_utilization_percent": round(float(get("min_utilization_percentage") or avg), 2),
                "maximum_daily_utilization_percent": round(float(get("max_utilization_percentage") or avg), 2),
                "arm_sku_name": get("arm_sku_name"), "period_start": period_start, "period_end": period_end},
            "scope": {"billing_scope": "/" + billing_scope.lstrip("/")}})
    return findings


def find_savings_plan_recommendations(recommendations, subscription_id, billing_scope, term, scope_mode):
    findings = []
    for item in recommendations:
        def get(obj, snake, camel):
            return obj.get(snake, obj.get(camel)) if isinstance(obj, dict) else getattr(obj, snake, None)
        props = get(item, "properties", "properties") or item
        detail = get(props, "recommendation_details", "recommendationDetails") or {}
        name = get(item, "name", "name") or get(item, "id", "id") or "unknown"
        amount = get(detail, "commitment_amount", "commitmentAmount")
        savings = get(detail, "savings_amount", "savingsAmount")
        util = get(detail, "average_utilization_percentage", "averageUtilizationPercentage")
        findings.append({"finding_key": f"azure:savings-plan-recommendation:{name}:{term}:{scope_mode}",
            "provider": "azure", "resource_id": get(item, "id", "id") or name,
            "resource_name": get(props, "arm_sku_name", "armSkuName") or "Azure Savings Plan",
            "resource_type": "SavingsPlanRecommendation",
            "reason": f"Azure recommends a {term} Savings Plan with an hourly commitment of {amount}.",
            "location": None, "estimated_monthly_savings": None,
            "evidence": {"term": get(props, "term", "term") or term,
                "lookback_period": get(props, "look_back_period", "lookBackPeriod") or "Last30Days",
                "commitment_amount": float(amount) if amount is not None else None,
                "commitment_granularity": get(props, "commitment_granularity", "commitmentGranularity"),
                "estimated_savings_amount": float(savings) if savings is not None else None,
                "savings_percentage": get(detail, "savings_percentage", "savingsPercentage"),
                "average_utilization_percentage": float(util) if util is not None else None,
                "currency": get(props, "currency_code", "currencyCode"), "billing_scope": billing_scope, "scope_mode": scope_mode},
            "scope": {"subscription_id": subscription_id}})
    return findings


def find_reservation_recommendations(recommendations: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    lookback_days = {"Last7Days": 7, "Last30Days": 30, "Last60Days": 60}
    for recommendation in recommendations:
        props = getattr(recommendation, "properties", None) or {}
        def get(key, default=None):
            return props.get(key, default) if isinstance(props, dict) else getattr(props, key, default)
        raw_savings = get("net_savings")
        if isinstance(raw_savings, dict):
            savings, currency = raw_savings.get("value"), raw_savings.get("currency")
        else:
            savings, currency = getattr(raw_savings, "value", raw_savings), getattr(raw_savings, "currency", None)
        try:
            savings = float(savings) if savings is not None else None
        except (TypeError, ValueError):
            savings = None
        period = get("look_back_period", "Last30Days")
        days = lookback_days.get(str(period), 30)
        monthly = savings * 30 / days if savings is not None else None
        resource_id = getattr(recommendation, "id", None) or getattr(recommendation, "name", None) or "unknown"
        sku = getattr(recommendation, "sku", None) or get("sku_name") or "unknown SKU"
        term = get("term")
        findings.append({"finding_key": f"azure:reservation-recommendation:{resource_id}", "provider": "azure",
            "resource_id": resource_id, "resource_name": str(sku), "resource_type": "ReservationRecommendation",
            "reason": f"Azure recommends a {term or 'term-unspecified'} reservation for {sku}.",
            "location": getattr(recommendation, "location", None),
            "estimated_monthly_savings": round(monthly, 2) if monthly is not None else None,
            "evidence": {"net_savings_over_lookback": savings, "savings_currency": currency,
                         "look_back_period": period, "look_back_days": days, "recommended_quantity": get("recommended_quantity"),
                         "term": term, "scope": get("scope"), "resource_type": get("resource_type"), "sku": str(sku)}})
    return findings


def find_cost_recommendations(recommendations: Iterable[Any]) -> list[dict[str, Any]]:
    findings = []
    for recommendation in recommendations:
        metadata = getattr(recommendation, "extended_properties", None) or {}
        resource_metadata = getattr(recommendation, "resource_metadata", None)
        resource_id = getattr(resource_metadata, "resource_id", None) or getattr(recommendation, "id", None) or "subscription"
        short_description = getattr(recommendation, "short_description", None)
        reason = (getattr(short_description, "solution", None) or getattr(recommendation, "description", None)
                  or getattr(recommendation, "label", None) or "Azure Advisor cost recommendation.")
        try:
            annual = float(metadata.get("annualSavingsAmount")) if metadata.get("annualSavingsAmount") is not None else None
        except (TypeError, ValueError):
            annual = None
        recommendation_id = getattr(recommendation, "name", None) or getattr(recommendation, "recommendation_type_id", None) or resource_id
        last_updated = getattr(recommendation, "last_updated", None)
        if hasattr(last_updated, "isoformat"):
            last_updated = last_updated.isoformat()
        findings.append({"finding_key": f"azure:advisor:{recommendation_id}", "provider": "azure", "resource_id": resource_id,
            "resource_name": resource_id.rsplit("/", 1)[-1], "resource_type": "AdvisorRecommendation",
            "reason": reason, "location": None, "estimated_monthly_savings": annual / 12 if annual is not None else None,
            "evidence": {"annual_savings": annual, "savings_currency": metadata.get("savingsCurrency"),
                         "category": getattr(recommendation, "category", None), "recommendation_type_id": getattr(recommendation, "recommendation_type_id", None), "impact": getattr(recommendation, "impact", None), "last_updated": last_updated}})
    return findings


def configured_reservation_billing_scopes():
    raw = os.getenv("AZURE_RESERVATION_BILLING_SCOPES", "").strip()
    if not raw:
        raw = os.getenv("AZURE_RESERVATION_BILLING_SCOPE", "").strip()
    return list(dict.fromkeys(scope.strip() for scope in raw.split(";") if scope.strip()))


def query_savings_plan_utilization(benefit_summaries, billing_scope):
    match = re.fullmatch(
        r"/?providers/Microsoft\.Billing/billingAccounts/([A-Za-z0-9:-]+)(?:/billingProfiles/([A-Za-z0-9_-]+))?",
        billing_scope)
    if not match:
        raise ValueError("AZURE_RESERVATION_BILLING_SCOPES entries must be Microsoft.Billing account or billing profile scopes.")
    today = datetime.now(timezone.utc).date()
    end = today - timedelta(days=1)
    start = end - timedelta(days=6)
    date_filter = f"properties/usageDate ge {start.isoformat()} AND properties/usageDate le {end.isoformat()}"
    if match.group(2):
        values = benefit_summaries.list_by_billing_profile_id(
            match.group(1), match.group(2), grain_parameter="Daily", filter=date_filter)
    else:
        values = benefit_summaries.list_by_billing_account_id(
            match.group(1), grain_parameter="Daily", filter=date_filter)
    return find_savings_plan_utilization(values, billing_scope, start.isoformat(), end.isoformat())


def query_reservation_utilization(summaries, billing_scope):
    if not re.fullmatch(r"/?providers/Microsoft\.Billing/billingAccounts/[A-Za-z0-9:-]+(?:/billingProfiles/[A-Za-z0-9_-]+)?", billing_scope):
        raise ValueError("AZURE_RESERVATION_BILLING_SCOPES entries must be Microsoft.Billing account or billing profile scopes.")
    today = datetime.now(timezone.utc).date()
    end = today - timedelta(days=1)
    start = end - timedelta(days=6)
    date_filter = f"properties/usageDate ge {start.isoformat()} AND properties/usageDate le {end.isoformat()}"
    values = summaries.list(resource_scope=billing_scope, grain="daily", filter=date_filter)
    return find_reservation_utilization(values, billing_scope, start.isoformat(), end.isoformat())


def run_scan(subscription_id: str | None = None, *, credential: Any = None, compute_client: Any = None,
             network_client: Any = None, advisor_client: Any = None, web_client: Any = None,
             consumption_client: Any = None, cost_client: Any = None, metrics_client: Any = None, storage_management_client: Any = None, servicebus_client: Any = None, eventgrid_client: Any = None, sql_client: Any = None, cosmos_client: Any = None, postgresql_client: Any = None, mysql_client: Any = None, redis_client: Any = None, redis_enterprise_client: Any = None, resource_client: Any = None, logs_query_client: Any = None) -> list[dict[str, Any]]:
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
        if advisor_client is None:
            from azure.mgmt.advisor import AdvisorManagementClient
            advisor_client = AdvisorManagementClient(credential, subscription_id)
        if web_client is None:
            from azure.mgmt.web import WebSiteManagementClient
            web_client = WebSiteManagementClient(credential, subscription_id)
        if metrics_client is None and credential is not None:
            from azure.monitor.query import MetricsQueryClient
            metrics_client = MetricsQueryClient(credential)
        if storage_management_client is None:
            from azure.mgmt.storage import StorageManagementClient
            storage_management_client = StorageManagementClient(credential, subscription_id)
        if servicebus_client is None:
            from azure.mgmt.servicebus import ServiceBusManagementClient
            servicebus_client = ServiceBusManagementClient(credential, subscription_id)
        if eventgrid_client is None:
            from azure.mgmt.eventgrid import EventGridManagementClient
            eventgrid_client = EventGridManagementClient(credential, subscription_id)
        if sql_client is None:
            from azure.mgmt.sql import SqlManagementClient
            sql_client = SqlManagementClient(credential, subscription_id)
        if cosmos_client is None:
            from azure.mgmt.cosmosdb import CosmosDBManagementClient
            cosmos_client = CosmosDBManagementClient(credential, subscription_id)
        if postgresql_client is None:
            from azure.mgmt.postgresqlflexibleservers import PostgreSQLManagementClient
            postgresql_client = PostgreSQLManagementClient(credential, subscription_id)
        if mysql_client is None:
            from azure.mgmt.mysqlflexibleservers import MySQLManagementClient
            mysql_client = MySQLManagementClient(credential, subscription_id)
        if redis_client is None:
            from azure.mgmt.redis import RedisManagementClient
            redis_client = RedisManagementClient(credential, subscription_id)
        if redis_enterprise_client is None:
            from azure.mgmt.redisenterprise import RedisEnterpriseManagementClient
            redis_enterprise_client = RedisEnterpriseManagementClient(credential, subscription_id)
        if resource_client is None:
            from azure.mgmt.resource import ResourceManagementClient
            resource_client = ResourceManagementClient(credential, subscription_id)
        if consumption_client is None:
            from azure.mgmt.consumption import ConsumptionManagementClient
            consumption_client = ConsumptionManagementClient(credential, subscription_id)
        if cost_client is None:
            from azure.mgmt.costmanagement import CostManagementClient
            cost_client = CostManagementClient(credential)
    errors = []
    findings = []
    reservation_billing_scopes = configured_reservation_billing_scopes()
    if cost_client is not None:
        def query_service_costs():
            from azure.mgmt.costmanagement.models import QueryAggregation, QueryDataset, QueryDefinition, QueryGrouping
            query = QueryDefinition(type="ActualCost", timeframe="TheLastMonth", dataset=QueryDataset(
                granularity="None", aggregation={"totalCost": QueryAggregation(name="PreTaxCost", function="Sum")},
                grouping=[QueryGrouping(type="Dimension", name="ServiceName"),
                          QueryGrouping(type="Dimension", name="Currency")]))
            return find_service_costs(cost_client.query.usage(
                scope=f"/subscriptions/{subscription_id}", parameters=query), subscription_id)
        _collect(findings, errors, "Azure cost by service", query_service_costs)
        def query_monthly_forecast():
            from azure.mgmt.costmanagement.models import ForecastAggregation, ForecastDataset, ForecastDefinition, ForecastTimePeriod
            now = datetime.now(timezone.utc).date()
            configured_horizon = os.getenv("COST_FORECAST_HORIZON_DAYS", "").strip()
            start, end = cost_forecast_period(now, int(configured_horizon) if configured_horizon else None)
            start_text = start.isoformat() + "T00:00:00Z"
            end_text = end.isoformat() + "T23:59:59Z"
            definition = ForecastDefinition(type="Usage", timeframe="Custom",
                time_period=ForecastTimePeriod(from_property=start_text, to=end_text),
                dataset=ForecastDataset(granularity="Daily",
                    aggregation={"totalCost": ForecastAggregation(name="PreTaxCost", function="Sum")}),
                include_actual_cost=True)
            response = cost_client.forecast.usage(scope=f"/subscriptions/{subscription_id}", parameters=definition)
            return find_cost_forecasts(response, subscription_id, start.isoformat(), end.isoformat())
        _collect(findings, errors, "Azure cost forecast", query_monthly_forecast)
        def query_cost_anomalies():
            from azure.mgmt.costmanagement.models import QueryAggregation, QueryDataset, QueryDefinition, QueryGrouping, QueryTimePeriod
            today = datetime.now(timezone.utc).date()
            latest = today - timedelta(days=1)
            start = latest - timedelta(days=28)
            query = QueryDefinition(type="ActualCost", timeframe="Custom",
                time_period=QueryTimePeriod(from_property=start.isoformat() + "T00:00:00Z", to=latest.isoformat() + "T23:59:59Z"),
                dataset=QueryDataset(granularity="Daily",
                    aggregation={"totalCost": QueryAggregation(name="PreTaxCost", function="Sum")},
                    grouping=[QueryGrouping(type="Dimension", name="ServiceName"), QueryGrouping(type="Dimension", name="Currency")]))
            result = cost_client.query.usage(scope=f"/subscriptions/{subscription_id}", parameters=query)
            return find_cost_anomalies(result, subscription_id)
        _collect(findings, errors, "Azure cost anomalies", query_cost_anomalies)
        benefit_summaries = getattr(cost_client, "benefit_utilization_summaries", None)
        if benefit_summaries is not None:
            for billing_scope in reservation_billing_scopes:
                _collect(findings, errors, f"Azure Savings Plan utilization ({billing_scope})",
                         lambda billing_scope=billing_scope: query_savings_plan_utilization(benefit_summaries, billing_scope))
        recommendations = getattr(cost_client, "benefit_recommendations", None)
        recommendation_scope = (os.getenv("AZURE_BENEFIT_RECOMMENDATION_SCOPE", "").strip()
                                or (reservation_billing_scopes[0] if reservation_billing_scopes else ""))
        if recommendation_scope and recommendations is not None:
            def query_savings_plan_recommendations(term, scope_mode):
                scope = recommendation_scope.lstrip("/")
                pattern = (r"subscriptions/[A-Za-z0-9-]+(?:/resourceGroups/[A-Za-z0-9._()-]+)?|"
                           r"providers/Microsoft\.Billing/billingAccounts/[A-Za-z0-9:-]+(?:/billingProfiles/[A-Za-z0-9_-]+)?")
                if not re.fullmatch(pattern, scope):
                    raise ValueError("AZURE_BENEFIT_RECOMMENDATION_SCOPE must be a subscription, resource group, billing account, or billing profile scope.")
                api_scope = "/" + scope
                values = recommendations.list(billing_scope=api_scope,
                    filter=f"properties/scope eq '{scope_mode}' AND properties/lookBackPeriod eq 'Last30Days' AND properties/term eq '{term}'",
                    expand="properties/allRecommendationDetails")
                return find_savings_plan_recommendations(values, subscription_id, api_scope, term, scope_mode)
            for term in ("P1Y", "P3Y"):
                for scope_mode in ("Shared", "Single"):
                    _collect(findings, errors, f"Azure Savings Plan recommendations ({term}, {scope_mode})",
                        lambda term=term, scope_mode=scope_mode:
                            query_savings_plan_recommendations(term, scope_mode))
    try:
        disks = list(compute_client.disks.list())
        findings.extend(find_unattached_disks(disks))
    except Exception as exc:
        disks = []
        errors.append(f"Managed disks: {exc}")
    _collect(findings, errors, "Public IP addresses",
             lambda: find_unassigned_public_ips(network_client.public_ip_addresses.list_all()))
    interface_reader = getattr(getattr(network_client, "network_interfaces", None), "list_all", None)
    interfaces = None
    if interface_reader:
        try:
            interfaces = list(interface_reader())
            findings.extend(find_unattached_network_interfaces(interfaces))
        except Exception as exc:
            errors.append(f"Network interfaces: {exc}")
    group_reader = getattr(getattr(network_client, "network_security_groups", None), "list_all", None)
    if group_reader and interfaces is not None:
        _collect(findings, errors, "Network security groups",
                 lambda: find_unassociated_network_security_groups(group_reader(), interfaces))
    snapshot_reader = getattr(getattr(compute_client, "snapshots", None), "list", None)
    if snapshot_reader:
        try:
            snapshots = list(snapshot_reader())
            findings.extend(find_orphaned_snapshots(snapshots, disks))
            findings.extend(find_stale_snapshots(snapshots, older_than_days=int(os.getenv("SNAPSHOT_STALE_DAYS", "90"))))
        except Exception as exc:
            errors.append(f"Disk snapshots: {exc}")
    if compute_client is not None and metrics_client is not None:
        def query_low_cpu_virtual_machines():
            days=max(1,int(os.getenv("VM_CPU_LOOKBACK_DAYS","7")))
            return find_low_cpu_virtual_machines(compute_client.virtual_machines.list_all(),metrics_client,days,float(os.getenv("VM_LOW_CPU_THRESHOLD_PERCENT","5")))
        _collect(findings,errors,"Azure VM CPU metrics",query_low_cpu_virtual_machines)
    if resource_client is not None and metrics_client is not None:
        def query_inactive_log_workspaces():
            days=max(1,int(os.getenv("LOG_INACTIVITY_DAYS","30")))
            workspaces=resource_client.resources.list(filter="resourceType eq 'Microsoft.OperationalInsights/workspaces'")
            return find_inactive_log_workspaces(workspaces,metrics_client,days)
        _collect(findings,errors,"Azure Log Analytics ingestion metrics",query_inactive_log_workspaces)
    if redis_client is not None and metrics_client is not None:
        def query_idle_redis_caches():
            days=max(1,int(os.getenv("CACHE_INACTIVITY_DAYS","7")))
            return find_idle_redis_caches(redis_client.redis.list_by_subscription(),metrics_client,days)
        _collect(findings,errors,"Azure Redis activity metrics",query_idle_redis_caches)
    if redis_enterprise_client is not None and metrics_client is not None:
        def query_idle_managed_redis_clusters():
            days=max(1,int(os.getenv("CACHE_INACTIVITY_DAYS","7")))
            return find_idle_managed_redis_clusters(redis_enterprise_client.redis_enterprise.list(),metrics_client,days)
        _collect(findings,errors,"Azure Managed Redis activity metrics",query_idle_managed_redis_clusters)
    if network_client is not None and metrics_client is not None:
        def query_idle_network_resources():
            days=max(1,int(os.getenv("NETWORK_INACTIVITY_DAYS","7")))
            return find_idle_network_resources(network_client.load_balancers.list_all(),network_client.nat_gateways.list_all(),metrics_client,days)
        _collect(findings,errors,"Azure load balancer and NAT activity metrics",query_idle_network_resources)
    if sql_client is not None and metrics_client is not None:
        def query_idle_sql_databases():
            days=max(1,int(os.getenv("DATABASE_INACTIVITY_DAYS","30")))
            findings=find_idle_sql_databases(sql_client.servers.list(),sql_client,metrics_client,days)
            managed_instances=getattr(sql_client,'managed_instances',None)
            if managed_instances is not None: findings.extend(find_idle_sql_managed_instances(managed_instances.list(),metrics_client,days))
            return findings
        _collect(findings,errors,"Azure SQL database activity metrics",query_idle_sql_databases)
    for engine, client in (("postgresql",postgresql_client),("mysql",mysql_client)):
        if client is not None and metrics_client is not None:
            def query_idle_flexible_servers(engine=engine,client=client):
                days=max(1,int(os.getenv("DATABASE_INACTIVITY_DAYS","30")))
                return find_idle_flexible_database_servers(client.servers.list(),metrics_client,engine,days)
            _collect(findings,errors,f"Azure {engine} Flexible Server activity metrics",query_idle_flexible_servers)
    if cosmos_client is not None and metrics_client is not None:
        def query_idle_cosmos_accounts():
            days=max(1,int(os.getenv("DATABASE_INACTIVITY_DAYS","30")))
            return find_idle_cosmos_accounts(cosmos_client.database_accounts.list(),metrics_client,days)
        _collect(findings,errors,"Azure Cosmos DB request-unit metrics",query_idle_cosmos_accounts)
    if resource_client is not None and metrics_client is not None:
        def query_idle_synapse_sql_pools():
            days = max(1, int(os.getenv("DATABASE_INACTIVITY_DAYS", "30")))
            pools = resource_client.resources.list(
                filter="resourceType eq 'Microsoft.Synapse/workspaces/sqlPools'")
            return find_idle_synapse_sql_pools(pools, metrics_client, days)
        _collect(findings, errors, "Azure Synapse SQL pool activity metrics",
                 query_idle_synapse_sql_pools)
    if os.getenv("AZURE_KEYVAULT_AUDIT_LOGS_CONFIRMED", "").lower() == "true" and os.getenv("AZURE_KEYVAULT_LOG_WORKSPACE_ID") and resource_client is not None and credential is not None:
        def query_unused_key_vault_secrets():
            from azure.monitor.query import LogsQueryClient
            from azure.keyvault.secrets import SecretClient
            days = max(1, int(os.getenv("SECRET_ACCESS_LOOKBACK_DAYS", "90")))
            table = os.getenv("AZURE_KEYVAULT_LOG_TABLE", "AZKVAuditLogs")
            if table not in {"AZKVAuditLogs", "AzureDiagnostics"}:
                raise ValueError("AZURE_KEYVAULT_LOG_TABLE must be AZKVAuditLogs or AzureDiagnostics.")
            if table == "AZKVAuditLogs":
                query = f"{table} | where TimeGenerated >= ago({days}d) | where OperationName == 'SecretGet' and HttpStatusCode between (200 .. 299) | project TimeGenerated, RequestUri"
            else:
                query = f"{table} | where TimeGenerated >= ago({days}d) | where Category == 'AuditEvent' and ResourceType == 'VAULTS' and OperationName == 'SecretGet' and httpStatusCode_d between (200 .. 299) | project TimeGenerated, requestUri_s"
            client = logs_query_client or LogsQueryClient(credential)
            result = client.query_workspace(os.environ["AZURE_KEYVAULT_LOG_WORKSPACE_ID"], query, timespan=timedelta(days=days))
            rows = [row for table_result in (getattr(result, "tables", None) or []) for row in table_result.rows]
            access_rows = [(row[0], row[1]) for row in rows if len(row) >= 2]
            records = []
            vaults = resource_client.resources.list(filter="resourceType eq 'Microsoft.KeyVault/vaults'")
            for vault in vaults:
                props = getattr(vault, "properties", None) or {}
                vault_uri = props.get("vaultUri") if isinstance(props, dict) else getattr(props, "vault_uri", None)
                name = getattr(vault, "name", None)
                if not vault_uri or not name:
                    continue
                client = SecretClient(vault_url=vault_uri, credential=credential)
                for secret in client.list_properties_of_secrets():
                    secret_name = getattr(secret, "name", None)
                    if secret_name:
                        records.append({"vault_host": urlsplit(vault_uri).netloc,
                            "secret_name": secret_name, "resource_id": f"{getattr(vault, 'id', name)}/secrets/{secret_name}",
                            "location": getattr(vault, "location", None)})
            return find_unused_key_vault_secrets(records, access_rows, days)
        _collect(findings, errors, "Key Vault access audit logs", query_unused_key_vault_secrets)
    if eventgrid_client is not None and metrics_client is not None:
        def query_idle_eventgrid():
            days=max(1,int(os.getenv("MESSAGE_INACTIVITY_DAYS","30")))
            topics=list(eventgrid_client.topics.list_by_subscription())
            domains=getattr(eventgrid_client,"domains",None)
            domain_topics=getattr(eventgrid_client,"domain_topics",None)
            if domains is not None and domain_topics is not None:
                for domain in domains.list_by_subscription():
                    parts=str(getattr(domain,"id","") or "").strip("/").split("/")
                    try:
                        group=parts[[part.lower() for part in parts].index("resourcegroups")+1]
                    except (ValueError,IndexError):
                        continue
                    topics.extend(domain_topics.list_by_domain(group,domain.name))
            return find_idle_eventgrid_topics(topics,metrics_client,days)
        _collect(findings,errors,"Azure Event Grid activity metrics",query_idle_eventgrid)
    if servicebus_client is not None and metrics_client is not None:
        def query_idle_servicebus():
            days=max(1,int(os.getenv("MESSAGE_INACTIVITY_DAYS","30")))
            return find_idle_servicebus_entities(servicebus_client.namespaces.list(),servicebus_client,metrics_client,days)
        _collect(findings,errors,"Azure Service Bus activity metrics",query_idle_servicebus)
    if storage_management_client is not None:
        def query_empty_blob_containers():
            from azure.storage.blob import BlobServiceClient
            return find_empty_blob_containers(storage_management_client.storage_accounts.list(), lambda endpoint: BlobServiceClient(endpoint, credential=credential))
        _collect(findings, errors, "Azure empty Blob Storage containers", query_empty_blob_containers)
    if web_client is not None:
        app_reader = getattr(getattr(web_client, "web_apps", None), "list", None)
        if app_reader and metrics_client:
            def query_inactive_functions():
                days = max(1, int(os.getenv("FUNCTION_INACTIVITY_DAYS", "30")))
                return find_inactive_function_apps(app_reader(), metrics_client, days)
            _collect(findings, errors, "Function App execution metrics", query_inactive_functions)
        plans = getattr(getattr(web_client, "app_service_plans", None), "list", None)
        if plans:
            _collect(findings, errors, "App Service plans",
                     lambda: find_empty_paid_app_service_plans(plans()))
    if advisor_client is not None:
        _collect(findings, errors, "Azure Advisor cost recommendations",
                 lambda: find_cost_recommendations(advisor_client.recommendations.list(filter="Category eq 'Cost'")))
    if consumption_client is not None:
        summaries = getattr(consumption_client, "reservations_summaries", None)
        if summaries is not None:
            for billing_scope in reservation_billing_scopes:
                _collect(findings, errors, f"Azure reservation utilization ({billing_scope})",
                         lambda billing_scope=billing_scope: query_reservation_utilization(summaries, billing_scope))
        _collect(findings, errors, "Azure reservation recommendations",
                 lambda: find_reservation_recommendations(consumption_client.reservation_recommendations.list(
                     resource_scope=f"subscriptions/{subscription_id}",
                     filter="properties/scope eq 'Single' AND properties/lookBackPeriod eq 'Last30Days'")))
        if getattr(consumption_client, "budgets", None) is not None:
            _collect(findings, errors, "Azure cost budgets",
                     lambda: find_budgets(consumption_client.budgets.list(scope=f"subscriptions/{subscription_id}")))
    if cost_client is not None and any(f.get("resource_type") in ("ManagedDisk", "DiskSnapshot") for f in findings):
        try:
            from azure.mgmt.costmanagement.models import QueryAggregation, QueryDataset, QueryDefinition, QueryGrouping
            query = QueryDefinition(type="ActualCost", timeframe="TheLastMonth", dataset=QueryDataset(
                granularity="None", aggregation={"totalCost": QueryAggregation(name="PreTaxCost", function="Sum")},
                grouping=[QueryGrouping(type="Dimension", name="ResourceId"),
                          QueryGrouping(type="Dimension", name="Currency")]))
            result = cost_client.query.usage(scope=f"/subscriptions/{subscription_id}", parameters=query)
            apply_resource_cost_estimates(findings, result)
        except Exception as exc:
            errors.append(f"Azure disk and snapshot cost estimates: {exc}")
    scanned_at = datetime.now(timezone.utc).isoformat()
    for finding in findings:
        finding["scanned_at"] = scanned_at
        finding.setdefault("scope", {"subscription_id": subscription_id})
    return ScanFindings(findings, errors=errors)


def run_scans(subscription_ids: str | None = None) -> list[dict[str, Any]]:
    """Run read-only scans for comma-separated subscriptions."""
    raw = subscription_ids or os.getenv("AZURE_SUBSCRIPTION_IDS") or os.getenv("AZURE_SUBSCRIPTION_ID", "")
    ids = list(dict.fromkeys(value.strip() for value in raw.split(",") if value.strip()))
    if not ids:
        raise ValueError("Set AZURE_SUBSCRIPTION_ID or AZURE_SUBSCRIPTION_IDS, or pass --subscription-id/--subscription-ids.")
    findings = []
    errors = []
    for subscription_id in ids:
        try:
            result = run_scan(subscription_id)
        except Exception as exc:
            errors.append(f"{subscription_id}: {exc}")
            continue
        findings.extend(result)
        errors.extend(f"{subscription_id}: {error}" for error in getattr(result, "errors", []))
    unique_findings = []
    seen = set()
    for finding in findings:
        key = finding.get("finding_key")
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        unique_findings.append(finding)
    return ScanFindings(unique_findings, errors=errors)
