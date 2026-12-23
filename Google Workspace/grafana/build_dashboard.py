#!/usr/bin/env python3
"""Writes google_workspace_k12.json, a Grafana dashboard for the 202800-202899 rules.

It reads wazuh-alerts through the OpenSearch data source the way SOCFortress CoPilot's own dashboards do (field names
as Graylog stores them: rule_id, rule_level, rule_description, data_gcp_protoPayload_...). Import it in Grafana
(Dashboards, New, Import) and pick the data source when asked.

    python3 build_dashboard.py
"""
import json
from pathlib import Path

DS = {"type": "grafana-opensearch-datasource", "uid": "${DS_WAZUH_ALERTS}"}
ALL = "rule_id:2028*"
PRINCIPAL = "data_gcp_protoPayload_authenticationInfo_principalEmail"
CALLER_IP = "data_gcp_protoPayload_requestMetadata_callerIp"
ORANGE, RED, PURPLE, GREEN, GREY = "#F85D3B", "#E5411D", "#884FFF", "#3BF8A9", "#A2A7B1"

panels = []
_id = [0]


def pid():
    _id[0] += 1
    return _id[0]


def target(query, bucket_aggs, metrics=None, ref="A", alias=""):
    return {"refId": ref, "datasource": DS, "query": query, "alias": alias, "timeField": "timestamp",
            "metrics": metrics or [{"id": "1", "type": "count"}], "bucketAggs": bucket_aggs}


def date_hist(interval="auto", bid="2"):
    return {"id": bid, "type": "date_histogram", "field": "timestamp",
            "settings": {"interval": interval, "min_doc_count": "0", "trimEdges": "0"}}


def terms(field, size="10", bid="3", order_by="_count"):
    return {"id": bid, "type": "terms", "field": field,
            "settings": {"min_doc_count": "1", "order": "desc", "orderBy": order_by, "size": size}}


def stat(title, query, x, y, w=4, h=5, color=ORANGE, unique=None, desc=""):
    metrics = [{"id": "1", "type": "cardinality", "field": unique}] if unique else [{"id": "1", "type": "count"}]
    panels.append({
        "id": pid(), "type": "stat", "title": title, "description": desc, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [target(query, [date_hist()], metrics)],
        "fieldConfig": {"defaults": {"unit": "locale", "color": {"mode": "fixed", "fixedColor": color},
                                     "mappings": [{"type": "special", "options": {"match": "null", "result": {"text": "0"}}}]},
                        "overrides": []},
        "options": {"colorMode": "value", "graphMode": "area", "justifyMode": "auto", "textMode": "value",
                    "reduceOptions": {"calcs": ["sum"] if not unique else ["max"], "fields": "", "values": False},
                    "orientation": "auto"},
    })


def table(title, query, field_list, x, y, w, h, size="10", desc=""):
    """Counts by one or more terms (nested), as rows."""
    aggs = [terms(f, size, str(3 + i)) for i, f in enumerate(field_list)]
    panels.append({
        "id": pid(), "type": "table", "title": title, "description": desc, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [target(query, aggs)],
        "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}}, "overrides": [
            {"matcher": {"id": "byName", "options": "Count"},
             "properties": [{"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic"}},
                            {"id": "color", "value": {"mode": "fixed", "fixedColor": ORANGE}}]}]},
        "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}},
    })


def raw_table(title, query, columns, x, y, w, h, desc=""):
    """The alert documents themselves, newest first."""
    panels.append({
        "id": pid(), "type": "table", "title": title, "description": desc, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [target(query, [], [{"id": "1", "type": "raw_data", "settings": {"size": "100", "order": "desc"}}])],
        "transformations": [{"id": "organize", "options": {
            "indexByName": {c: i for i, c in enumerate(columns)},
            "renameByName": {"timestamp": "Time", "rule_level": "Level", "rule_description": "Alert",
                             PRINCIPAL: "Account", CALLER_IP: "Source IP"},
            "excludeByName": {}}},
            {"id": "filterFieldsByName", "options": {"include": {"names": columns}}}],
        "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}}, "overrides": [
            {"matcher": {"id": "byName", "options": "rule_level"},
             "properties": [{"id": "custom.width", "value": 70},
                            {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                            {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                                {"color": GREY, "value": None}, {"color": "#E0A030", "value": 8},
                                {"color": ORANGE, "value": 12}, {"color": RED, "value": 14}]}}]},
            {"matcher": {"id": "byName", "options": "timestamp"}, "properties": [{"id": "custom.width", "value": 180}]},
        ]},
        "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False},
                    "sortBy": [{"displayName": "Time", "desc": True}]},
    })


def timeseries(title, query, split_field, x, y, w, h, size="8", interval="5m", desc=""):
    panels.append({
        "id": pid(), "type": "timeseries", "title": title, "description": desc, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [target(query, [terms(split_field, size, "3"), date_hist(interval, "2")])],
        "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "barAlignment": 0, "fillOpacity": 85,
                                                "lineWidth": 0, "stacking": {"mode": "normal", "group": "A"},
                                                "axisSoftMin": 0}, "color": {"mode": "palette-classic"}},
                        "overrides": []},
        "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["sum"], "sortBy": "Total",
                               "sortDesc": True},
                    "tooltip": {"mode": "multi", "sort": "desc"}},
    })


def row(title, y):
    panels.append({"id": pid(), "type": "row", "title": title, "collapsed": False,
                   "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []})


# Headline numbers -----------------------------------------------------------------------------------------------
stat("Workspace events", ALL, 0, 0, color=GREY, desc="Every Google Workspace audit event Wazuh received (rule 202800 and its children).")
stat("High severity alerts", ALL + " AND rule_level:>=12", 4, 0, color=RED, desc="Alerts at level 12 and above.")
stat("Failed sign-ins", "rule_id:202801 OR rule_id:202802 OR rule_id:202803", 8, 0, color=ORANGE)
stat("Google account warnings", "rule_id:[202804 TO 202810]", 12, 0, color=RED,
     desc="Suspicious sign-ins, leaked passwords, 2-Step Verification turned off, mail forwarded out.")
stat("Risky app grants", "rule_id:202830 OR rule_id:202831", 16, 0, color=PURPLE,
     desc="Users who gave a third-party app access to their Gmail or all of their Drive.")
stat("Admin changes", "rule_id:[202820 TO 202826]", 20, 0, color=PURPLE)

# What happened ------------------------------------------------------------------------------------------------
row("What needs a look", 5)
raw_table("High severity alerts (level 10+)", ALL + " AND rule_level:>=10",
          ["timestamp", "rule_level", "rule_description", PRINCIPAL, CALLER_IP], 0, 6, 15, 11,
          desc="Newest first. Takeovers, super admin changes, password sprays and consent phishing land here.")
table("Alerts by type", ALL + " AND rule_level:>=5", ["rule_description"], 15, 6, 9, 11, size="15")
timeseries("Alerts over time", ALL + " AND rule_level:>=5", "rule_description", 0, 17, 24, 8, size="10")

# Sign-ins -----------------------------------------------------------------------------------------------------
row("Sign-ins", 25)
table("Failed sign-ins by source IP", "rule_id:202801 OR rule_id:202802 OR rule_id:202803", [CALLER_IP], 0, 26, 8, 9,
      desc="One address failing across many accounts is a password spray (rule 202803).")
table("Failed sign-ins by account", "rule_id:202801 OR rule_id:202802 OR rule_id:202803", [PRINCIPAL], 8, 26, 8, 9,
      desc="Many failures on one account is a brute force (rule 202802).")
table("Google's own account warnings", "rule_id:[202804 TO 202810]", ["rule_description", CALLER_IP], 16, 26, 8, 9,
      desc="Suspicious sign-ins, leaked passwords, government-backed attacks, 2-Step Verification turned off, mail forwarding.")

# Admins and apps ----------------------------------------------------------------------------------------------
row("Admins and apps", 35)
table("Admin changes by admin", "rule_id:[202820 TO 202826]", [PRINCIPAL, "rule_description"], 0, 36, 12, 9)
table("Gmail or Drive app grants by user", "rule_id:202830 OR rule_id:202831", [PRINCIPAL], 12, 36, 12, 9, size="20",
      desc="A wave of grants in a short time is the consent-phishing pattern (rule 202831).")

dashboard = {
    "__inputs": [{"name": "DS_WAZUH_ALERTS", "label": "Wazuh alerts", "description": "OpenSearch data source on wazuh-alerts-*",
                  "type": "datasource", "pluginId": "grafana-opensearch-datasource", "pluginName": "OpenSearch"}],
    "__requires": [{"type": "datasource", "id": "grafana-opensearch-datasource", "name": "OpenSearch", "version": "2.0.0"},
                   {"type": "grafana", "id": "grafana", "name": "Grafana", "version": "10.4.0"}],
    "title": "Google Workspace: K-12 Security Overview",
    "uid": "socfortress-gws-k12",
    "tags": ["socfortress", "google-workspace", "k12", "wazuh"],
    "description": "SOCFortress Wazuh-Rules pack 202800-202899: Google Workspace account takeover, admin changes and consent phishing.",
    "editable": True, "graphTooltip": 1, "schemaVersion": 39, "version": 1, "refresh": "1m",
    "time": {"from": "now-6h", "to": "now"}, "timepicker": {}, "timezone": "browser",
    "templating": {"list": [{"type": "adhoc", "name": "Filters", "datasource": DS, "filters": [], "hide": 0}]},
    "annotations": {"list": []}, "links": [
        {"title": "Rule pack", "type": "link", "url": "https://github.com/socfortress/Wazuh-Rules/tree/main/Google%20Workspace",
         "targetBlank": True, "icon": "external link"}],
    "panels": panels,
}

out = Path(__file__).with_name("google_workspace_k12.json")
out.write_text(json.dumps(dashboard, indent=2) + "\n")
print("wrote %s (%d panels)" % (out, len(panels)))
