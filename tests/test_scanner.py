from types import SimpleNamespace
import pytest
from datetime import datetime, timedelta, timezone
from open_azure_scanner import scanner, cli
from open_azure_scanner.scanner import (find_orphaned_snapshots, find_stale_snapshots,
    find_unassigned_public_ips, find_unattached_disks, find_unattached_network_interfaces,
    find_unassociated_network_security_groups, find_empty_paid_app_service_plans, find_reservation_recommendations, find_savings_plan_recommendations, find_budgets, find_service_costs, find_cost_forecasts, cost_forecast_period, find_cost_anomalies, find_cost_recommendations, find_inactive_function_apps, find_empty_blob_containers, find_idle_servicebus_entities, find_idle_eventgrid_topics, find_idle_sql_databases, find_idle_sql_managed_instances, find_idle_flexible_database_servers, find_idle_synapse_sql_pools, find_idle_network_resources, find_idle_redis_caches, find_idle_managed_redis_clusters, find_idle_cosmos_accounts, find_inactive_log_workspaces, find_low_cpu_virtual_machines, find_unused_key_vault_secrets, run_scan)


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
         SimpleNamespace(id="/snapshot/current", name="current", creation_data=SimpleNamespace(source_resource_id="/disk/active")),
         SimpleNamespace(id="/snapshot/child", name="child", creation_data=SimpleNamespace(source_resource_id="/snapshot/current"))],
        [SimpleNamespace(id="/disk/active")],
    )
    assert [item["resource_name"] for item in findings] == ["old"]


def test_find_stale_snapshots_uses_age_threshold():
    now = datetime.now(timezone.utc)
    findings = find_stale_snapshots([
        SimpleNamespace(id="/snapshot/old", name="old", time_created=now - timedelta(days=100)),
        SimpleNamespace(id="/snapshot/new", name="new", time_created=now - timedelta(days=20)),
    ], older_than_days=90, now=now)
    assert [item["resource_name"] for item in findings] == ["old"]


def test_find_unattached_network_interfaces_only():
    findings = find_unattached_network_interfaces([
        SimpleNamespace(id="/nic/free", name="free", virtual_machine=None, ip_configurations=[]),
        SimpleNamespace(id="/nic/used", name="used", virtual_machine=object(), ip_configurations=[]),
    ])
    assert [item["resource_name"] for item in findings] == ["free"]


def test_find_unassociated_security_groups_only():
    groups = [SimpleNamespace(id="/nsg/used", name="used"), SimpleNamespace(id="/nsg/free", name="free")]
    interfaces = [SimpleNamespace(network_security_group=SimpleNamespace(id="/nsg/used"), ip_configurations=[])]
    findings = find_unassociated_network_security_groups(groups, interfaces)
    assert [item["resource_name"] for item in findings] == ["free"]


def test_find_empty_paid_app_service_plans_excludes_free_shared_and_used_plans():
    findings = find_empty_paid_app_service_plans([
        SimpleNamespace(id="/plans/paid", name="paid", properties=SimpleNamespace(number_of_sites=0), sku=SimpleNamespace(name="P1v3", tier="PremiumV3")),
        SimpleNamespace(id="/plans/free", name="free", properties=SimpleNamespace(number_of_sites=0), sku=SimpleNamespace(name="F1", tier="Free")),
        SimpleNamespace(id="/plans/shared", name="shared", properties=SimpleNamespace(number_of_sites=0), sku=SimpleNamespace(name="D1", tier="Shared")),
        SimpleNamespace(id="/plans/used", name="used", properties=SimpleNamespace(number_of_sites=1), sku=SimpleNamespace(name="P1v3", tier="PremiumV3")),
        SimpleNamespace(id="/plans/unknown", name="unknown", properties=SimpleNamespace(number_of_sites=None), sku=SimpleNamespace(name="P1v3", tier="PremiumV3")),
    ])
    assert [item["resource_name"] for item in findings] == ["paid"]


def test_find_reservation_recommendations_normalize_lookback_savings():
    recommendations = [SimpleNamespace(
        id="/subscriptions/sub/recommendations/reservation-1", name="reservation-1", sku="Standard_DS1_v2",
        location="eastus", properties=SimpleNamespace(net_savings=SimpleNamespace(value=7, currency="USD"),
        look_back_period="Last7Days", recommended_quantity=2, term="P1Y", scope="Single",
        resource_type="VirtualMachines"))]
    finding = find_reservation_recommendations(recommendations)[0]
    assert finding["resource_type"] == "ReservationRecommendation"
    assert finding["estimated_monthly_savings"] == 30
    assert finding["evidence"]["savings_currency"] == "USD"
    assert finding["evidence"]["recommended_quantity"] == 2


def test_apply_resource_cost_estimates_uses_only_unambiguous_resource_costs():
    findings = [
        {"resource_type": "ManagedDisk", "resource_id": "/subscriptions/S/disks/d1", "evidence": {}},
        {"resource_type": "DiskSnapshot", "resource_id": "/subscriptions/S/snapshots/s1", "evidence": {}},
    ]
    result = SimpleNamespace(
        columns=[SimpleNamespace(name="ResourceId"), SimpleNamespace(name="Currency"), SimpleNamespace(name="totalCost")],
        rows=[["/subscriptions/s/disks/d1", "USD", 8.25],
              ["/subscriptions/S/snapshots/s1", "USD", 3],
              ["/subscriptions/S/snapshots/s1", "EUR", 2]])
    scanner.apply_resource_cost_estimates(findings, result)
    assert findings[0]["estimated_monthly_savings"] == 8.25
    assert findings[0]["evidence"]["cost_currency"] == "USD"
    assert findings[1].get("estimated_monthly_savings") is None


def test_find_service_costs_reads_service_currency_and_cost_columns():
    result = SimpleNamespace(columns=[SimpleNamespace(name="ServiceName"), SimpleNamespace(name="Currency"),
                                      SimpleNamespace(name="totalCost")],
                             rows=[["Virtual Machines", "USD", 42.5]])
    finding = find_service_costs(result, "sub-1")[0]
    assert finding["resource_type"] == "ServiceCost"
    assert finding["resource_name"] == "Virtual Machines"
    assert finding["evidence"] == {"cost": 42.5, "currency": "USD", "period": "TheLastMonth"}




def test_cost_forecast_period_defaults_to_month_end_and_accepts_horizon():
    today = datetime(2026, 12, 11).date()
    assert cost_forecast_period(today) == (today.replace(day=1), today.replace(day=31))
    assert cost_forecast_period(today, 30) == (today.replace(day=1), datetime(2027, 1, 10).date())
    with pytest.raises(ValueError):
        cost_forecast_period(today, 0)
    with pytest.raises(ValueError):
        cost_forecast_period(today, 366)

def test_find_cost_forecasts_splits_actual_and_forecast_costs():
    result = SimpleNamespace(columns=[SimpleNamespace(name="PreTaxCost"), SimpleNamespace(name="UsageDate"),
        SimpleNamespace(name="CostStatus"), SimpleNamespace(name="Currency")],
        rows=[[40, "2026-12-01", "Actual", "USD"], [60, "2026-12-31", "Forecast", "USD"]])
    finding = find_cost_forecasts(result, "sub-1", "2026-12-01", "2026-12-31")[0]
    assert finding["resource_type"] == "CostForecast"
    assert finding["evidence"]["actual_cost_to_date"] == 40
    assert finding["evidence"]["forecast_cost"] == 60
    assert finding["evidence"]["projected_month_total"] == 100
    assert finding["evidence"]["projected_period_total"] == 100
    assert finding["evidence"]["period_start"] == "2026-12-01"
    assert finding["evidence"]["period_end"] == "2026-12-31"
    assert finding["evidence"]["forecast_basis"] == "azure_cost_management_forecast_api"
    extended = SimpleNamespace(columns=result.columns,
        rows=[[40, "2026-12-01", "Actual", "USD"], [60, "2026-12-31", "Forecast", "USD"],
              [20, "2027-01-05", "Forecast", "USD"]])
    extended_finding = find_cost_forecasts(extended, "sub-1", "2026-12-01", "2027-01-10")[0]
    assert extended_finding["evidence"]["projected_month_total"] == 100
    assert extended_finding["evidence"]["projected_period_total"] == 120
    short = SimpleNamespace(columns=result.columns, rows=[[40, "2026-12-01", "Actual", "USD"],
                                                      [20, "2026-12-20", "Forecast", "USD"]])
    short_finding = find_cost_forecasts(short, "sub-1", "2026-12-01", "2026-12-20")[0]
    assert short_finding["evidence"]["projected_month_total"] is None

def test_find_cost_anomalies_compares_yesterday_to_prior_same_weekdays():
    days = ["2026-12-14", "2026-12-07", "2026-11-30", "2026-11-23"]
    rows = [[20, day, "Compute", "USD"] for day in days] + [[100, "2026-12-21", "Compute", "USD"]]
    result = SimpleNamespace(columns=[SimpleNamespace(name="PreTaxCost"), SimpleNamespace(name="UsageDate"),
        SimpleNamespace(name="ServiceName"), SimpleNamespace(name="Currency")], rows=rows)
    findings = find_cost_anomalies(result, "sub-1", today=datetime(2026, 12, 22).date())
    assert len(findings) == 1
    assert findings[0]["resource_type"] == "Cost_Anomaly"
    assert findings[0]["evidence"]["impact"] == 80


def test_run_scan_queries_cost_management_by_service(monkeypatch):
    import sys
    from types import ModuleType
    models = ModuleType("azure.mgmt.costmanagement.models")
    models.QueryAggregation = lambda **kwargs: SimpleNamespace(**kwargs)
    models.QueryDataset = lambda **kwargs: SimpleNamespace(**kwargs)
    models.QueryDefinition = lambda **kwargs: SimpleNamespace(**kwargs)
    models.QueryGrouping = lambda **kwargs: SimpleNamespace(**kwargs)
    models.QueryTimePeriod = lambda **kwargs: SimpleNamespace(**kwargs)
    models.ForecastAggregation = lambda **kwargs: SimpleNamespace(**kwargs)
    models.ForecastDataset = lambda **kwargs: SimpleNamespace(**kwargs)
    models.ForecastDefinition = lambda **kwargs: SimpleNamespace(**kwargs)
    models.ForecastTimePeriod = lambda **kwargs: SimpleNamespace(**kwargs)
    for name in ("azure", "azure.mgmt", "azure.mgmt.costmanagement"):
        package = ModuleType(name)
        package.__path__ = []
        monkeypatch.setitem(sys.modules, name, package)
    monkeypatch.setitem(sys.modules, "azure.mgmt.costmanagement.models", models)
    query = {}
    result = SimpleNamespace(columns=[SimpleNamespace(name="ServiceName"), SimpleNamespace(name="Currency"),
                                      SimpleNamespace(name="totalCost")],
                             rows=[["Storage", "USD", 15]])
    today = datetime.now(timezone.utc).date()
    latest = today - timedelta(days=1)
    dates = [latest - timedelta(days=7 * week) for week in range(1, 5)]
    anomaly = SimpleNamespace(columns=[SimpleNamespace(name="UsageDate"), SimpleNamespace(name="ServiceName"),
        SimpleNamespace(name="Currency"), SimpleNamespace(name="PreTaxCost")],
        rows=[[day.strftime("%Y%m%d"), "Compute", "USD", 20] for day in dates] +
             [[latest.strftime("%Y%m%d"), "Compute", "USD", 100]])
    forecast = SimpleNamespace(columns=[SimpleNamespace(name="PreTaxCost"), SimpleNamespace(name="CostStatus"), SimpleNamespace(name="Currency")],
        rows=[[100, "Forecast", "USD"]])
    def usage(**kwargs):
        query.update(kwargs)
        return anomaly if kwargs["parameters"].timeframe == "Custom" else result
    benefit_query = {}
    benefit_summary = SimpleNamespace(properties=SimpleNamespace(
        benefit_id="sp-1", benefit_order_id="order-1", sku_name="Compute Savings Plan",
        avg_utilization_percentage=70, min_utilization_percentage=50, max_utilization_percentage=90))
    benefits = SimpleNamespace(list_by_billing_profile_id=lambda *args, **kwargs:
        benefit_query.update({"args": args, **kwargs}) or [benefit_summary])
    recommendation_calls = []
    recommendation = {"id": "/recommendations/sp-1", "properties": {
        "recommendationDetails": {"commitmentAmount": 0.16, "savingsAmount": 21.4,
            "averageUtilizationPercentage": 75, "savingsPercentage": 9.8},
        "armSkuName": "Compute_Savings_Plan", "lookBackPeriod": "Last30Days", "currencyCode": "USD"}}
    benefit_recommendations = SimpleNamespace(list=lambda **kwargs:
        recommendation_calls.append(kwargs) or [recommendation])
    client = SimpleNamespace(query=SimpleNamespace(usage=usage),
        forecast=SimpleNamespace(usage=lambda **kwargs: forecast), benefit_utilization_summaries=benefits,
        benefit_recommendations=benefit_recommendations)
    monkeypatch.setenv("AZURE_RESERVATION_BILLING_SCOPE",
        "providers/Microsoft.Billing/billingAccounts/ABC/billingProfiles/PROFILE1")
    monkeypatch.setenv("AZURE_BENEFIT_RECOMMENDATION_SCOPE", "subscriptions/sub-1/resourceGroups/rg1")
    findings = run_scan("sub-1", compute_client=SimpleNamespace(disks=SimpleNamespace(list=lambda: [])),
                        network_client=SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: [])),
                        cost_client=client)
    assert query["scope"] == "/subscriptions/sub-1"
    assert query["parameters"].timeframe == "Custom"
    assert any(item["resource_type"] == "ServiceCost" for item in findings)
    assert any(item["resource_type"] == "Cost_Anomaly" for item in findings)
    assert any(item["resource_type"] == "CostForecast" for item in findings)
    assert benefit_query["args"] == ("ABC", "PROFILE1")
    assert benefit_query["grain_parameter"] == "Daily"
    assert "usageDate ge" in benefit_query["filter"]
    savings_plan = next(item for item in findings
        if item["resource_type"] == "CommitmentUtilization" and item["evidence"]["commitment_type"] == "SavingsPlan")
    assert savings_plan["evidence"]["average_utilization_percent"] == 70
    purchase = next(item for item in findings if item["resource_type"] == "SavingsPlanRecommendation")
    assert purchase["evidence"]["commitment_amount"] == 0.16
    assert purchase["evidence"]["estimated_savings_amount"] == 21.4
    assert len(recommendation_calls) == 4
    assert all(call["billing_scope"] == "/subscriptions/sub-1/resourceGroups/rg1" for call in recommendation_calls)
    assert any("P1Y" in call["filter"] for call in recommendation_calls)
    assert any("P3Y" in call["filter"] for call in recommendation_calls)
    assert any("Shared" in call["filter"] for call in recommendation_calls)
    assert any("Single" in call["filter"] for call in recommendation_calls)



def test_find_idle_synapse_sql_pools_requires_full_zero_activity_window():
    pool = SimpleNamespace(id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Synapse/workspaces/ws/sqlPools/warehouse",
                           name="warehouse", location="eastus")
    result = SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[
        SimpleNamespace(total=0), SimpleNamespace(total=0), SimpleNamespace(total=0)])])])
    calls = []
    metrics = SimpleNamespace(query_resource=lambda *args, **kwargs:
        calls.append((args, kwargs)) or result)
    findings = find_idle_synapse_sql_pools([pool], metrics, lookback_days=3)
    assert len(findings) == 1
    assert findings[0]["resource_type"] == "SynapseSqlPool"
    assert findings[0]["evidence"]["metric"] == "ActiveQueries"
    assert calls[0][0][1] == ["ActiveQueries"]
    assert calls[0][1]["aggregations"] == ["Total"]
    result.metrics[0].timeseries[0].data[-1].total = 1
    assert find_idle_synapse_sql_pools([pool], metrics, lookback_days=3) == []
    result.metrics[0].timeseries[0].data[-1].total = 0
    result.metrics[0].timeseries[0].data.pop()
    assert find_idle_synapse_sql_pools([pool], metrics, lookback_days=3) == []



def test_run_scan_lists_synapse_pools_and_queries_activity_metrics(monkeypatch):
    monkeypatch.setenv("DATABASE_INACTIVITY_DAYS", "1")
    pool = SimpleNamespace(id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Synapse/workspaces/ws/sqlPools/warehouse",
                           name="warehouse", location="eastus")
    resource_calls = []
    resource_client = SimpleNamespace(resources=SimpleNamespace(list=lambda **kwargs:
        resource_calls.append(kwargs) or [pool]))
    metrics = SimpleNamespace(query_resource=lambda *args, **kwargs:
        SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[
            SimpleNamespace(total=0)])])]))
    findings = run_scan("sub", compute_client=SimpleNamespace(disks=SimpleNamespace(list=lambda: [])),
        network_client=SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: [])),
        resource_client=resource_client, metrics_client=metrics)
    assert {"filter": "resourceType eq 'Microsoft.Synapse/workspaces/sqlPools'"} in resource_calls
    assert any(item["resource_type"] == "SynapseSqlPool" for item in findings)


def test_find_budgets_reports_amount_and_enabled_thresholds():
    budget = SimpleNamespace(id="/subscriptions/sub/budgets/monthly", name="monthly",
        properties=SimpleNamespace(amount=500, time_grain="Monthly", category="Cost",
        current_spend=SimpleNamespace(amount=125, unit="USD"),
        notifications={"half": SimpleNamespace(enabled=True, threshold=50),
                       "disabled": SimpleNamespace(enabled=False, threshold=90)}))
    finding = find_budgets([budget])[0]
    assert finding["resource_type"] == "CostBudget"
    assert finding["evidence"]["amount"] == 500
    assert finding["evidence"]["current_spend_currency"] == "USD"
    assert finding["evidence"]["alert_thresholds_percent"] == [50]


def test_find_cost_recommendations_include_estimated_monthly_savings():
    recommendation = SimpleNamespace(name="rec-1", id="/recommendations/rec-1", category="Cost",
        resource_metadata=SimpleNamespace(resource_id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"),
        extended_properties={"annualSavingsAmount": "1200", "savingsCurrency": "USD"},
        short_description=SimpleNamespace(solution="Right-size this VM"), description=None, recommendation_type_id="idle-vm", last_updated=datetime(2026, 12, 1, tzinfo=timezone.utc))
    finding = find_cost_recommendations([recommendation])[0]
    assert finding["resource_type"] == "AdvisorRecommendation"
    assert finding["estimated_monthly_savings"] == 100
    assert finding["evidence"]["savings_currency"] == "USD"
    assert finding["evidence"]["last_updated"] == "2026-12-01T00:00:00+00:00"


def test_run_scan_uses_subscription_scoped_readers():
    compute = SimpleNamespace(disks=SimpleNamespace(list=lambda: [SimpleNamespace(id="/disk/1", name="one", disk_state="Unattached", managed_by=None, location="eastus")]))
    network = SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: []))
    findings = run_scan("sub-123", compute_client=compute, network_client=network)
    assert findings[0]["scope"] == {"subscription_id": "sub-123"}
    assert findings[0]["scanned_at"]


def test_run_scan_collects_managed_redis_activity():
    compute = SimpleNamespace(disks=SimpleNamespace(list=lambda: []), virtual_machines=SimpleNamespace(list_all=lambda: []))
    network = SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: []),
        load_balancers=SimpleNamespace(list_all=lambda: []), nat_gateways=SimpleNamespace(list_all=lambda: []))
    cluster = SimpleNamespace(id="/subscriptions/sub/providers/Microsoft.Cache/redisEnterprise/cache1", name="cache1")
    redis_enterprise = SimpleNamespace(redis_enterprise=SimpleNamespace(list=lambda: [cluster]))
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(maximum=0) for _ in range(30)])])])
    findings = run_scan("sub-123", compute_client=compute, network_client=network,
        redis_enterprise_client=redis_enterprise, metrics_client=Metrics())
    assert any(item["resource_type"] == "ManagedRedis" for item in findings)


def test_run_scan_collects_cosmos_account_activity():
    account=SimpleNamespace(id="/subscriptions/sub/providers/Microsoft.DocumentDB/databaseAccounts/db1",name="db1")
    cosmos=SimpleNamespace(database_accounts=SimpleNamespace(list=lambda: [account]))
    compute=SimpleNamespace(disks=SimpleNamespace(list=lambda: []))
    network=SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: []))
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=0) for _ in range(30)])])])
    findings=run_scan("sub-123",compute_client=compute,network_client=network,
        cosmos_client=cosmos,metrics_client=Metrics())
    assert any(item["resource_type"]=="CosmosDBAccount" for item in findings)


def test_run_scan_includes_advisor_recommendations(monkeypatch):
    compute = SimpleNamespace(disks=SimpleNamespace(list=lambda: []))
    network = SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: []))
    advisor = SimpleNamespace(recommendations=SimpleNamespace(list=lambda **kwargs: [SimpleNamespace(
        name="idle-vm", id="/subscriptions/sub/recommendations/idle-vm", category="Cost", resource_metadata=None,
        extended_properties={}, short_description=SimpleNamespace(solution="Review VM"), description=None, recommendation_type_id="idle")]))
    web = SimpleNamespace(app_service_plans=SimpleNamespace(list=lambda: [
        SimpleNamespace(id="/subscriptions/sub/plans/empty", name="empty", location="eastus",
                        properties=SimpleNamespace(number_of_sites=0),
                        sku=SimpleNamespace(name="P1v3", tier="PremiumV3")),
    ]))
    reservation_query = {}
    reservation = SimpleNamespace(id="/subscriptions/sub/recommendations/ri-1", name="ri-1", sku="Standard_DS1_v2",
        location="eastus", properties=SimpleNamespace(net_savings=SimpleNamespace(value=30, currency="USD"),
        look_back_period="Last30Days", recommended_quantity=1, term="P1Y", scope="Single",
        resource_type="VirtualMachines"))
    budget_query = {}
    budget = SimpleNamespace(id="/subscriptions/sub/budgets/monthly", name="monthly",
        properties=SimpleNamespace(amount=500, time_grain="Monthly", current_spend=None, notifications={}))
    monkeypatch.setenv("AZURE_RESERVATION_BILLING_SCOPE", "providers/Microsoft.Billing/billingAccounts/ABC")
    utilization_query = {}
    summary = SimpleNamespace(properties=SimpleNamespace(reservation_id="reservation-1", reservation_order_id="order-1",
        sku_name="Standard_DS1_v2", avg_utilization_percentage=75, reserved_hours=168, used_hours=126))
    consumption = SimpleNamespace(reservation_recommendations=SimpleNamespace(
        list=lambda **kwargs: reservation_query.update(kwargs) or [reservation]),
        reservations_summaries=SimpleNamespace(list=lambda **kwargs: utilization_query.update(kwargs) or [summary]),
        budgets=SimpleNamespace(list=lambda **kwargs: budget_query.update(kwargs) or [budget]))
    findings = run_scan("sub-123", compute_client=compute, network_client=network,
                        advisor_client=advisor, web_client=web, consumption_client=consumption)
    assert any(item["resource_type"] == "AdvisorRecommendation" for item in findings)
    plan_finding = next(item for item in findings if item["resource_type"] == "AppServicePlan")
    assert plan_finding["scope"] == {"subscription_id": "sub-123"}
    assert reservation_query["resource_scope"] == "subscriptions/sub-123"
    assert "Last30Days" in reservation_query["filter"]
    assert utilization_query["resource_scope"] == "providers/Microsoft.Billing/billingAccounts/ABC"
    assert utilization_query["grain"] == "daily"
    assert "usageDate ge" in utilization_query["filter"]
    utilization = next(item for item in findings if item["resource_type"] == "CommitmentUtilization")
    assert utilization["evidence"]["average_utilization_percent"] == 75
    assert utilization["scope"] == {"billing_scope": "/providers/Microsoft.Billing/billingAccounts/ABC"}
    assert any(item["resource_type"] == "ReservationRecommendation" for item in findings)
    assert budget_query["scope"] == "subscriptions/sub-123"
    assert any(item["resource_type"] == "CostBudget" for item in findings)


def test_run_scan_keeps_findings_when_one_service_fails():
    compute = SimpleNamespace(disks=SimpleNamespace(list=lambda: []))
    network = SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: [
        SimpleNamespace(id="/ips/free", name="free", ip_configuration=None, location="eastus")
    ]))
    web = SimpleNamespace(app_service_plans=SimpleNamespace(
        list=lambda: (_ for _ in ()).throw(RuntimeError("permission denied"))))
    findings = run_scan("sub-123", compute_client=compute, network_client=network, web_client=web)
    assert any(item["resource_type"] == "PublicIPAddress" for item in findings)
    assert findings.errors == ["App Service plans: permission denied"]


def test_cli_reports_partial_scan_errors(monkeypatch, capsys):
    monkeypatch.setattr(scanner, "run_scans", lambda _scope: scanner.ScanFindings(
        [], errors=["one service denied access"]))
    assert cli.main(["scan", "--subscription-id", "sub-test"]) == 1
    captured = capsys.readouterr()
    assert "Scan warning: one service denied access" in captured.err


def test_run_scan_requires_subscription():
    with pytest.raises(ValueError, match="AZURE_SUBSCRIPTION_ID"):
        run_scan("")


def test_run_scans_continues_after_one_scope_fails(monkeypatch):
    scanned = []

    def fake_run_scan(scope):
        scanned.append(scope)
        if scope == "scope-a":
            raise RuntimeError("not authorized")
        return [{"scope": {"subscription_id": scope}}]

    monkeypatch.setattr(scanner, "run_scan", fake_run_scan)
    results = scanner.run_scans("scope-a,scope-b")
    assert scanned == ["scope-a", "scope-b"]
    assert len(results) == 1
    assert results.errors == ["scope-a: not authorized"]


def test_run_scans_runs_each_subscription_once(monkeypatch):
    scanned = []
    monkeypatch.setattr(scanner, "run_scan", lambda scope: scanned.append(scope) or [{"scope": {"subscription_id": scope}}])
    results = scanner.run_scans("sub-a, sub-b,sub-a")
    assert scanned == ["sub-a", "sub-b"]
    assert len(results) == 2


def test_configured_reservation_billing_scopes_supports_multiple_and_legacy(monkeypatch):
    monkeypatch.setenv("AZURE_RESERVATION_BILLING_SCOPES", "scope-a; scope-b;scope-a")
    monkeypatch.setenv("AZURE_RESERVATION_BILLING_SCOPE", "legacy-scope")
    assert scanner.configured_reservation_billing_scopes() == ["scope-a", "scope-b"]
    monkeypatch.delenv("AZURE_RESERVATION_BILLING_SCOPES")
    assert scanner.configured_reservation_billing_scopes() == ["legacy-scope"]


def test_run_scan_reports_reservation_utilization_for_multiple_billing_scopes(monkeypatch):
    monkeypatch.setenv("AZURE_RESERVATION_BILLING_SCOPES",
        "providers/Microsoft.Billing/billingAccounts/ABC;providers/Microsoft.Billing/billingAccounts/XYZ")
    calls = []
    summary = SimpleNamespace(properties=SimpleNamespace(reservation_id="reservation-1",
        avg_utilization_percentage=75, reserved_hours=168, used_hours=126))
    consumption = SimpleNamespace(
        reservations_summaries=SimpleNamespace(list=lambda **kwargs: calls.append(kwargs) or [summary]),
        reservation_recommendations=SimpleNamespace(list=lambda **kwargs: []))
    results = run_scan("sub-123", compute_client=SimpleNamespace(disks=SimpleNamespace(list=lambda: [])),
        network_client=SimpleNamespace(public_ip_addresses=SimpleNamespace(list_all=lambda: [])),
        consumption_client=consumption)
    utilization = [item for item in results if item["resource_type"] == "CommitmentUtilization"]
    assert len(calls) == 2
    assert {call["resource_scope"] for call in calls} == {
        "providers/Microsoft.Billing/billingAccounts/ABC",
        "providers/Microsoft.Billing/billingAccounts/XYZ"}
    assert {item["scope"]["billing_scope"] for item in utilization} == {
        "/providers/Microsoft.Billing/billingAccounts/ABC",
        "/providers/Microsoft.Billing/billingAccounts/XYZ"}


def test_run_scans_deduplicates_shared_billing_scope_findings(monkeypatch):
    shared = {"finding_key": "azure:commitment-utilization:billing-account:reservation:date",
              "scope": {"billing_scope": "billing-account"}}
    monkeypatch.setattr(scanner, "run_scan", lambda _scope: [shared.copy()])
    results = scanner.run_scans("sub-a,sub-b")
    assert len(results) == 1
    assert results[0]["scope"] == {"billing_scope": "billing-account"}


def test_inactive_function_app_requires_returned_zero_metrics():
    app = SimpleNamespace(kind="functionapp", id="/apps/fn", name="fn", location="eastus")
    metric = SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=0), SimpleNamespace(total=0)])])
    client = SimpleNamespace(query_resource=lambda *args, **kwargs: SimpleNamespace(metrics=[metric]))
    assert find_inactive_function_apps([app], client, 2)[0]["evidence"]["execution_count"] == 0
    empty = SimpleNamespace(query_resource=lambda *args, **kwargs: SimpleNamespace(metrics=[]))
    assert find_inactive_function_apps([app], empty, 2) == []
    partial = SimpleNamespace(query_resource=lambda *args, **kwargs: SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=0)])])]))
    assert find_inactive_function_apps([app], partial, 2) == []


def test_empty_blob_containers_checks_first_blob_only():
    class Service:
        def list_containers(self):
            return [SimpleNamespace(name="empty"), SimpleNamespace(name="used")]
        def get_container_client(self, name):
            items = [] if name == "empty" else [object()]
            return SimpleNamespace(list_blobs=lambda: iter(items))
    account = SimpleNamespace(name="acct", id="/accounts/acct", location="eastus", primary_endpoints=SimpleNamespace(blob="https://acct.blob.core.windows.net"))
    findings = find_empty_blob_containers([account], lambda _endpoint: Service())
    assert len(findings) == 1
    assert findings[0]["resource_name"] == "empty"


def test_idle_servicebus_entities_require_zero_message_metrics():
    ns = SimpleNamespace(id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/ns", name="ns", location="eastus")
    class Bus:
        queues = SimpleNamespace(list_by_namespace=lambda **kwargs: [SimpleNamespace(name="idle-q"), SimpleNamespace(name="active-q")])
        topics = SimpleNamespace(list_by_namespace=lambda **kwargs: [SimpleNamespace(name="idle-topic")])
    class Metrics:
        def query_resource(self, _rid, names, **kwargs):
            value = 1 if names == ["OutgoingMessages"] and kwargs["filter"] == "EntityName eq 'active-q'" else 0
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=value)])])])
    findings = find_idle_servicebus_entities([ns], Bus(), Metrics(), 1)
    assert {item["resource_type"] for item in findings} == {"ServiceBusQueue", "ServiceBusTopic"}


def test_idle_eventgrid_topics_require_returned_zero_metrics():
    topic = SimpleNamespace(id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid/topics/topic1", name="topic1", location="eastus")
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=0)])])])
    findings = find_idle_eventgrid_topics([topic], Metrics(), 1)
    assert len(findings) == 1
    assert findings[0]["resource_type"] == "EventGridTopic"
    assert findings[0]["evidence"]["publish_success_count"] == 0
    partial = SimpleNamespace(query_resource=lambda *_args, **_kwargs: SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[])])]))
    assert find_idle_eventgrid_topics([topic], partial, 2) == []


def test_idle_sql_databases_require_zero_connection_metrics():
    server = SimpleNamespace(id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Sql/servers/sql1", name="sql1", location="eastus")
    class Sql:
        databases = SimpleNamespace(list_by_server=lambda *_args: [SimpleNamespace(id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Sql/servers/sql1/databases/db1", name="db1"), SimpleNamespace(id="/db/master", name="master")])
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=0)])])])
    findings = find_idle_sql_databases([server], Sql(), Metrics(), 1)
    assert len(findings) == 1
    assert findings[0]["resource_type"] == "SqlDatabase"
    assert findings[0]["evidence"]["successful_connections"] == 0


def test_idle_sql_managed_instances_require_complete_zero_worker_and_io_metrics():
    instance=SimpleNamespace(id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/managedInstances/mi1",name="mi1",location="eastus")
    class Metrics:
        def query_resource(self, rid, names, **kwargs):
            assert rid==instance.id
            assert names in (["avg_workers_percent"],["io_requests"])
            assert kwargs["aggregations"]==["Maximum"]
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(maximum=0) for _ in range(3)])])])
    findings=find_idle_sql_managed_instances([instance],Metrics(),3)
    assert len(findings)==1
    assert findings[0]["resource_type"]=="SqlManagedInstance"
    class PartialMetrics(Metrics):
        def query_resource(self, rid, names, **kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(maximum=0)])])])
    assert find_idle_sql_managed_instances([instance],PartialMetrics(),3)==[]



def test_run_scan_collects_sql_managed_instance_activity(monkeypatch):
    monkeypatch.setenv("DATABASE_INACTIVITY_DAYS","1")
    instance=SimpleNamespace(id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/managedInstances/mi1",name="mi1",location="eastus")
    sql=SimpleNamespace(servers=SimpleNamespace(list=lambda:[]),managed_instances=SimpleNamespace(list=lambda:[instance]))
    compute=SimpleNamespace(disks=SimpleNamespace(list=lambda:[]))
    network=SimpleNamespace(network_security_groups=SimpleNamespace(list_all=lambda:[]))
    metrics=SimpleNamespace(query_resource=lambda *_args,**_kwargs:SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(maximum=0)])])]))
    findings=run_scan("s",compute_client=compute,network_client=network,sql_client=sql,metrics_client=metrics)
    assert any(item["resource_type"]=="SqlManagedInstance" for item in findings)


def test_idle_flexible_database_servers_require_complete_zero_connection_metrics():
    servers=[SimpleNamespace(id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1",name="pg1",location="eastus"),SimpleNamespace(id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforMySQL/flexibleServers/my1",name="my1",location="eastus")]
    class Metrics:
        def query_resource(self, _rid, names, **kwargs):
            assert names==["active_connections"] and kwargs["aggregations"]==["Maximum"]
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(maximum=0) for _ in range(30)])])])
    pg=find_idle_flexible_database_servers(servers[:1],Metrics(),"postgresql",30)
    my=find_idle_flexible_database_servers(servers[1:],Metrics(),"mysql",30)
    assert pg[0]["resource_type"]=="PostgreSQLFlexibleServer"
    assert my[0]["resource_type"]=="MySQLFlexibleServer"


def test_run_scan_collects_flexible_database_server_activity(monkeypatch):
    monkeypatch.setenv("DATABASE_INACTIVITY_DAYS","1")
    server=SimpleNamespace(id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1",name="pg1",location="eastus")
    servers=SimpleNamespace(servers=SimpleNamespace(list=lambda:[server]))
    compute=SimpleNamespace(disks=SimpleNamespace(list=lambda:[]))
    network=SimpleNamespace(network_security_groups=SimpleNamespace(list_all=lambda:[]))
    metrics=SimpleNamespace(query_resource=lambda *_args,**_kwargs:SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(maximum=0)])])]))
    findings=run_scan("s",compute_client=compute,network_client=network,postgresql_client=servers,metrics_client=metrics)
    assert any(item["resource_type"]=="PostgreSQLFlexibleServer" for item in findings)

def test_idle_load_balancer_and_nat_require_zero_byte_metrics():
    load_balancer = SimpleNamespace(id="/subscriptions/sub/loadBalancers/lb1", name="lb1", location="eastus")
    nat_gateway = SimpleNamespace(id="/subscriptions/sub/natGateways/nat1", name="nat1", location="eastus")
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=0)])])])
    findings = find_idle_network_resources([load_balancer], [nat_gateway], Metrics(), 1)
    assert {item["resource_type"] for item in findings} == {"LoadBalancer", "NatGateway"}


def test_idle_managed_redis_clusters_require_returned_maximum_connection_metrics():
    cluster = SimpleNamespace(id="/subscriptions/sub/providers/Microsoft.Cache/redisEnterprise/cache1", name="cache1", location="eastus")
    class Metrics:
        def query_resource(self, _rid, _names, **kwargs):
            assert kwargs["aggregations"] == ["Maximum"]
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(maximum=0)])])])
    findings = find_idle_managed_redis_clusters([cluster], Metrics(), 1)
    assert len(findings) == 1
    assert findings[0]["resource_type"] == "ManagedRedis"
    assert findings[0]["evidence"]["maximum_connected_clients"] == 0


def test_idle_managed_redis_clusters_do_not_report_missing_metrics():
    cluster = SimpleNamespace(id="/subscriptions/sub/providers/Microsoft.Cache/redisEnterprise/cache1", name="cache1")
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[])
    assert find_idle_managed_redis_clusters([cluster], Metrics(), 1) == []


def test_idle_cosmos_accounts_require_returned_zero_request_units():
    account=SimpleNamespace(id="/subscriptions/sub/providers/Microsoft.DocumentDB/databaseAccounts/db1",name="db1",location="eastus")
    class Metrics:
        def query_resource(self, _rid, _names, **kwargs):
            assert kwargs["aggregations"] == ["Total"]
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(total=0)])])])
    findings=find_idle_cosmos_accounts([account],Metrics(),1)
    assert len(findings)==1
    assert findings[0]["resource_type"]=="CosmosDBAccount"


def test_idle_cosmos_accounts_do_not_report_missing_metrics():
    account=SimpleNamespace(id="/subscriptions/sub/providers/Microsoft.DocumentDB/databaseAccounts/db1",name="db1")
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs): return SimpleNamespace(metrics=[])
    assert find_idle_cosmos_accounts([account],Metrics(),1)==[]


def test_idle_redis_caches_require_returned_connection_metrics():
    cache = SimpleNamespace(id="/subscriptions/sub/providers/Microsoft.Cache/Redis/cache1", name="cache1", location="eastus")
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(average=0)])])])
    findings = find_idle_redis_caches([cache], Metrics(), 1)
    assert len(findings) == 1
    assert findings[0]["evidence"]["average_connected_clients"] == 0


def test_inactive_log_workspaces_require_zero_ingestion_metric():
    workspace = SimpleNamespace(id="/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/logs", name="logs", location="eastus")
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(count=0)])])])
    findings = find_inactive_log_workspaces([workspace], Metrics(), 1)
    assert len(findings) == 1
    assert findings[0]["evidence"]["ingested_records"] == 0


def test_low_cpu_vms_require_full_window_metric_coverage():
    vm = SimpleNamespace(id="/subscriptions/sub/virtualMachines/vm1", name="vm1", location="eastus")
    class Metrics:
        def query_resource(self, _rid, _names, **_kwargs):
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[SimpleNamespace(data=[SimpleNamespace(average=1) for _ in range(7)])])])
    findings = find_low_cpu_virtual_machines([vm], Metrics(), 7, 5)
    assert len(findings) == 1
    assert findings[0]["evidence"]["average_cpu_percent"] == 1


def test_unused_key_vault_secrets_match_successful_access_by_vault_and_name():
    now = datetime(2026, 12, 23, tzinfo=timezone.utc)
    records = [
        {"vault_host": "one.vault.azure.net", "secret_name": "used",
         "resource_id": "/vaults/one/secrets/used"},
        {"vault_host": "one.vault.azure.net", "secret_name": "old",
         "resource_id": "/vaults/one/secrets/old"},
    ]
    rows = [(now - timedelta(days=5), "https://one.vault.azure.net/secrets/used/version")]
    findings = find_unused_key_vault_secrets(records, rows, 90, now)
    assert [item["resource_name"] for item in findings] == ["old"]
    assert findings[0]["evidence"]["audit_event"] == "SecretGet"


def test_idle_eventgrid_domain_topics_match_parent_metric_dimension():
    domain_id = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid/domains/domain1"
    topics = [
        SimpleNamespace(id=domain_id + "/topics/idle", name="idle", location="eastus"),
        SimpleNamespace(id=domain_id + "/topics/active", name="active", location="eastus"),
    ]
    class Metrics:
        def query_resource(self, resource_id, _names, **_kwargs):
            assert resource_id == domain_id
            return SimpleNamespace(metrics=[SimpleNamespace(timeseries=[
                SimpleNamespace(metadata_values=[SimpleNamespace(name=SimpleNamespace(value="Topic"), value="idle")],
                    data=[SimpleNamespace(total=0)]),
                SimpleNamespace(metadata_values=[SimpleNamespace(name=SimpleNamespace(value="Topic"), value="active")],
                    data=[SimpleNamespace(total=3)]),
            ])])
    findings = find_idle_eventgrid_topics(topics, Metrics(), 1)
    assert [item["resource_name"] for item in findings] == ["idle"]
    assert findings[0]["resource_type"] == "EventGridDomainTopic"
