# Open Azure Scanner

A read-only CLI using the official Azure SDK for Python. It currently finds unattached managed disks and unassigned public IP addresses. It does not change resources or estimate savings; verify each resource and its actual billing before acting.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

## Authenticate and scan

Uses Azure Identity's `DefaultAzureCredential`. For local development use `az login`; in production use a managed identity, workload identity, or service principal through the standard credential chain. Grant Reader access to the target subscription.

```bash
export AZURE_SUBSCRIPTION_ID="<subscription-id>"
open-azure-scanner scan
open-azure-scanner scan --output json > findings.json
```

Only list operations run. A disk or IP can be intentionally retained, and pricing varies by SKU and region. Findings are review prompts, not deletion instructions.

## Development

```bash
pip install -e '.[dev]'
pytest
```

MIT licensed.
