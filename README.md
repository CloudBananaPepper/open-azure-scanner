# Open Azure Scanner

A read-only scanner using the official Azure SDK for Python and Azure Advisor. It finds paid App Service plans with no assigned apps, unattached managed disks and network interfaces, unassociated network security groups, unassigned public IP addresses, orphaned and old snapshots, Azure Advisor cost recommendations, subscription-scoped reservation purchase recommendations, one-year and three-year Savings Plan purchase recommendations at configured billing scope, and configured subscription cost budgets, Actual Cost grouped by service for the last completed billing month, an Azure Cost Management forecast (current month by default; set COST_FORECAST_HORIZON_DAYS to 1 to 365 future days), daily cost anomaly findings when yesterday's service cost exceeds twice the prior four same-weekday average by more than 10 currency units, seven-day Azure reservation utilization, and Azure Savings Plan utilization from a configured billing scope. Advisor estimates are shown as monthly savings when annual savings metadata is available. Disk and snapshot findings include last completed-month ActualCost by ResourceId when Azure returns one positive cost in a single currency. The scanner does not change resources; verify each finding before acting.

Azure SQL Database inactivity checks use successful connections. SQL Managed Instance checks use daily maximum worker utilization and I/O request metrics and report an instance only when both remain zero for the full DATABASE_INACTIVITY_DAYS window (default 30); unsupported or partial telemetry remains unknown. Grant Microsoft.Sql/managedInstances/read and Microsoft.Insights/metrics/read at subscription scope.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

## Authenticate and scan

Uses Azure Identity's `DefaultAzureCredential`. For local development use `az login`; in production use a managed identity, workload identity, or service principal through the standard credential chain. Grant read access to App Service plans, Compute, Network, Azure Advisor recommendations, Consumption reservation recommendations, subscription budgets, and Cost Management Query access at subscription scope. To include reservation and Savings Plan utilization, set `AZURE_RESERVATION_BILLING_SCOPES` to semicolon-separated billing account or billing profile scopes (for example, `providers/Microsoft.Billing/billingAccounts/12345;providers/Microsoft.Billing/billingAccounts/67890/billingProfiles/PROFILE1`). The existing `AZURE_RESERVATION_BILLING_SCOPE` remains supported for one scope. Grant `Microsoft.Consumption/reservationSummaries/read` and Cost Management benefit recommendation and utilization summary read access at that billing scope. Savings Plan purchase recommendations use a 30-day lookback for one-year and three-year terms. Set `AZURE_BENEFIT_RECOMMENDATION_SCOPE` to a subscription, resource group, billing account, or billing profile to query that scope; when unset, recommendations use the first configured `AZURE_RESERVATION_BILLING_SCOPES` entry or the legacy `AZURE_RESERVATION_BILLING_SCOPE`.

```bash
export AZURE_SUBSCRIPTION_ID="<subscription-id>"
open-azure-scanner scan
open-azure-scanner scan --output json > findings.json
```

Scan several subscriptions in one run with `open-azure-scanner scan --subscription-ids sub-a,sub-b`, or set `AZURE_SUBSCRIPTION_IDS`. Each finding records its subscription scope.

## API, scheduled scans, and finding history

Run the local API service. It scans every `SCAN_INTERVAL_HOURS` (default 6), stores scan and finding history in SQLite, and keeps finding status updates across later scans. `SNAPSHOT_STALE_DAYS` sets the snapshot review threshold (default 90 days).

```bash
open-azure-scanner serve --subscription-ids sub-a,sub-b --host 127.0.0.1 --port 8000
```

Endpoints: `GET /health`, `GET /status`, `POST /scan`, `GET /findings` (optional `status` and `resource_type` filters), `PUT /findings/{finding_key}/status` with `{"status":"fixed"}` (also `open`, `dismissed`, `in_progress`), `GET /summary`, and `GET /scans`. Set `SCANNER_DATABASE` to change the database path. Keep the service on localhost unless it is protected by an authenticated reverse proxy.

Only list operations run. A disk or IP can be intentionally retained, and pricing varies by SKU and region. Findings are review prompts, not deletion instructions.

## Docker

```bash
docker build -t open-azure-scanner .
docker run --rm -p 8000:8000 -e AZURE_SUBSCRIPTION_ID="$AZURE_SUBSCRIPTION_ID" -v azure-scanner-data:/data open-azure-scanner
```

The image runs as a non-root user. Provide Azure managed or workload identity through the container platform. Protect the API with an authenticated proxy if exposing it beyond the host.

## Development

```bash
pip install -e '.[dev]'
pytest
```

MIT licensed.


Function inactivity checks query daily Azure Monitor FunctionExecutionCount totals over FUNCTION_INACTIVITY_DAYS (default 30) and require a datapoint for every day in the window. Grant Microsoft.Insights/metrics/read. Missing or unsupported execution metrics are left unclassified.

Blob container checks list storage accounts and test each container for one blob. Grant subscription Reader and Storage Blob Data Reader permissions; findings are review prompts, not deletion instructions.

Service Bus inactivity checks compare per-entity daily incoming/outgoing message totals over MESSAGE_INACTIVITY_DAYS (default 30) and require a datapoint for every day in the window. Grant Service Bus namespace/entity read, Azure Monitor metric read, and subscription Reader access. Entities with missing metrics are left unclassified.

Event Grid topic/domain inactivity checks use daily PublishSuccessCount totals over MESSAGE_INACTIVITY_DAYS (default 30) and require a datapoint for every day in the window. Grant Microsoft.EventGrid/topics/read, Microsoft.EventGrid/domains/read, and Microsoft.Insights/metrics/read. Missing metric data remains unclassified.

Azure SQL Database and Cosmos DB inactivity checks use daily successful-connection and TotalRequestUnits totals over DATABASE_INACTIVITY_DAYS (default 30), and require a metric point for every day in the window. Grant SQL server/database read and Azure Monitor metric read permissions. Master databases and databases with missing metric data are not classified. Synapse dedicated SQL pools use daily ActiveQueries totals over the same window and require a datapoint for every day; grant subscription resource read and Azure Monitor metric read permissions.

Load balancer and NAT gateway inactivity checks use daily ByteCount totals over NETWORK_INACTIVITY_DAYS (default 7) and require a metric point for every day in the window. Grant network resource read and Azure Monitor metric read permissions. Missing metrics remain unknown; resource types without a supported byte metric are not classified.

Azure Cache for Redis inactivity checks query daily average connected clients over CACHE_INACTIVITY_DAYS (default 7) and require a metric point for every day in the window. Azure Managed Redis clusters use daily maximum connectedclients over the same complete window. Missing or partial telemetry remains unknown. Grant Redis resource read and Azure Monitor metric read permissions. Grant Redis Enterprise resource read permission.

Log Analytics workspace inactivity checks query daily Ingestion Volume counts over LOG_INACTIVITY_DAYS (default 30) and require a metric point for every day in the window. Grant subscription resource read and Azure Monitor metric read permissions. Missing metrics remain unknown.

VM inactivity checks query daily Percentage CPU averages over VM_CPU_LOOKBACK_DAYS (default 7) and report a mean below VM_LOW_CPU_THRESHOLD_PERCENT (default 5). At least one datapoint per day is required; missing coverage remains unknown.


Key Vault secret access-age checks are opt-in with AZURE_KEYVAULT_AUDIT_LOGS_CONFIRMED=true and AZURE_KEYVAULT_LOG_WORKSPACE_ID. SECRET_ACCESS_LOOKBACK_DAYS defaults to 90. Configure Key Vault AuditEvent diagnostics to the workspace first. AZURE_KEYVAULT_LOG_TABLE accepts AZKVAuditLogs (default) or AzureDiagnostics. Grant vault resource read, secret list, and Log Analytics query permissions.

Azure Database for PostgreSQL and MySQL Flexible Server inactivity checks require zero daily maximum active_connections metrics over DATABASE_INACTIVITY_DAYS (default 30). Grant Microsoft.DBforPostgreSQL/flexibleServers/read, Microsoft.DBforMySQL/flexibleServers/read, and Microsoft.Insights/metrics/read; every daily metric point must be present.

## Automated releases

The monthly release workflow runs package smoke checks and creates a patch release when the repository has changes since its previous release. It can also be started manually from GitHub Actions. Each release sends a summary through the CloudBananaPepper contact API. Configure these repository Actions secrets for email delivery:

- `CONTACT_ALERT_API_URL`: the contact API's `/internal/alert` endpoint.
- `CONTACT_ALERT_SECRET`: the matching internal alert secret.
