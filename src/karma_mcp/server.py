#!/usr/bin/env python3
"""
Simple MCP server for Karma Alerts using the MCP Python SDK (MCPServer)
"""

import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urljoin, urlparse

import httpx
from mcp.server.mcpserver import MCPServer

from .prompts import (
    ALERT_ANALYSIS_PROMPT,
    BUSINESS_IMPACT_PROMPT,
    INCIDENT_RESPONSE_PROMPT,
    KUBERNETES_CONTEXT_PROMPT,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Import version info from package metadata
try:
    from importlib.metadata import version

    __version__ = version("karma-mcp")
except ImportError:
    __version__ = "unknown"

# Configuration from environment variables
KARMA_URL = os.getenv("KARMA_URL", "http://localhost:8080")

# Create MCP server
mcp = MCPServer("karma-mcp")


# Add prompt resources to help Claude analyze alerts effectively
@mcp.resource("prompts://alert-analysis")
async def get_alert_analysis_prompt() -> str:
    """Comprehensive prompt for alert analysis and troubleshooting"""
    return ALERT_ANALYSIS_PROMPT


@mcp.resource("prompts://incident-response")
async def get_incident_response_prompt() -> str:
    """Guidelines for incident response and escalation"""
    return INCIDENT_RESPONSE_PROMPT


@mcp.resource("prompts://kubernetes-context")
async def get_kubernetes_context_prompt() -> str:
    """Kubernetes-specific context for alert interpretation"""
    return KUBERNETES_CONTEXT_PROMPT


@mcp.resource("prompts://business-impact")
async def get_business_impact_prompt() -> str:
    """Business impact assessment guidelines for alert prioritization"""
    return BUSINESS_IMPACT_PROMPT


# Log server startup information
logger.info(f"🚀 Starting Karma MCP Server v{__version__}")
logger.info(f"🌐 Karma URL configured: {KARMA_URL}")
logger.info("📚 Added alert analysis prompts for enhanced AI assistance")


# Shared httpx.AsyncClient owned by the FastAPI lifespan in http_server.py.
# When set, all tool calls reuse it (one connection pool, no per-call SSL
# context / pool churn). When not set — e.g. stdio mode, tests with
# unmocked tool calls — each call falls back to a short-lived client.
_karma_client: httpx.AsyncClient | None = None


def set_karma_client(client: httpx.AsyncClient | None) -> None:
    """Install (or clear) the shared client used by tool calls."""
    global _karma_client
    _karma_client = client


@asynccontextmanager
async def karma_client():
    """Yield an httpx.AsyncClient for a single tool call.

    Reuses the shared client installed by the app lifespan when available;
    otherwise opens and closes a fresh client.
    """
    if _karma_client is not None and not _karma_client.is_closed:
        yield _karma_client
    else:
        async with httpx.AsyncClient() as client:
            yield client


DEFAULT_GROUP_LIMIT = 50


async def fetch_karma_alerts(group_limit: int = DEFAULT_GROUP_LIMIT):
    """Fetch alerts data from Karma API with common error handling.

    Args:
        group_limit: Maximum alerts to return per alert group. Karma's own
            server-side default is 5, which silently truncates groups that
            have more alerts than that. Bumped to 50 here so tool callers
            see the full picture by default; bump higher when listing
            alerts in noisy clusters.
    """
    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                headers={"Content-Type": "application/json"},
                json={"defaultGroupLimit": group_limit},
            )

            if response.status_code != 200:
                return None, f"Error fetching alerts: code {response.status_code}"

            data = response.json()
            grids = data.get("grids", [])

            if not grids:
                return None, "No active alerts"

            return data, None

    except Exception as e:
        return None, f"Error connecting to Karma: {str(e)}"


def extract_label_value(labels: list, name: str, default: str = "unknown") -> str:
    """Extract a label value from a list of label objects"""
    if not labels:
        return default
    for label in labels:
        if label.get("name", "") == name:
            return label.get("value", default)
    return default


def labels_list_to_dict(labels: list) -> dict:
    """Convert a list of {name, value} label objects to a flat dict"""
    result = {}
    if labels:
        for label in labels:
            name = label.get("name", "")
            if name:
                result[name] = label.get("value", "")
    return result


def resolve_severity(
    group_labels_dict: dict,
    alert_labels_dict: dict,
    shared_labels_dict: dict | None = None,
    default: str = "none",
) -> str:
    """Resolve severity by checking group labels, shared labels, then alert labels.

    Karma stores labels in three locations:
    - group.labels: labels used for grouping (e.g. alertname)
    - group.shared.labels: labels common to all alerts, deduplicated from
      individual alerts by Karma
    - alert.labels: per-alert labels unique to each alert instance

    Severity is typically deduplicated into shared.labels when it is the same
    across all alerts in a group.
    """
    if shared_labels_dict is None:
        shared_labels_dict = {}
    severity = (
        group_labels_dict.get("severity")
        or shared_labels_dict.get("severity")
        or alert_labels_dict.get("severity")
    )
    return severity if severity else default


def extract_alert_metadata(group, alert):
    """Extract common alert metadata (alertname, severity, namespace, cluster)"""
    group_labels = group.get("labels", [])
    alert_labels = alert.get("labels", [])
    shared_labels = group.get("shared", {}).get("labels", [])

    group_labels_dict = labels_list_to_dict(group_labels)
    alert_labels_dict = labels_list_to_dict(alert_labels)
    shared_labels_dict = labels_list_to_dict(shared_labels)

    alertname = group_labels_dict.get(
        "alertname", extract_label_value(group_labels, "alertname", "Unknown")
    )

    severity = resolve_severity(
        group_labels_dict, alert_labels_dict, shared_labels_dict
    )

    namespace = (
        alert_labels_dict.get("namespace")
        or shared_labels_dict.get("namespace")
        or group_labels_dict.get("namespace", "N/A")
    )

    # Extract cluster from alertmanager info
    cluster = "unknown"
    for am in alert.get("alertmanager", []):
        if "cluster" in am:
            cluster = am["cluster"]
            break

    return {
        "alertname": alertname,
        "severity": severity,
        "namespace": namespace,
        "cluster": cluster,
        "state": alert.get("state", "unknown"),
        "starts_at": alert.get("startsAt", ""),
        "group_id": group.get("id", ""),
        "receiver": alert.get("receiver", "unknown"),
    }


def format_alert_summary(alerts_data, include_clusters=False):
    """Format alert data into a readable summary"""
    total_alerts = 0
    severity_counts = {"critical": 0, "warning": 0, "info": 0, "none": 0}
    state_counts = {"active": 0, "suppressed": 0}
    cluster_counts = {}

    grids = alerts_data.get("grids", [])

    for grid in grids:
        for group in grid.get("alertGroups", []):
            alerts = group.get("alerts", [])
            total_alerts += len(alerts)

            for alert in alerts:
                metadata = extract_alert_metadata(group, alert)

                # Count by severity
                severity = metadata["severity"]
                if severity in severity_counts:
                    severity_counts[severity] += 1

                # Count by state
                state = metadata["state"]
                if state in state_counts:
                    state_counts[state] += 1

                # Count by cluster if needed
                if include_clusters:
                    cluster = metadata["cluster"]
                    cluster_counts[cluster] = cluster_counts.get(cluster, 0) + 1

    # Format summary matching the expected test format
    summary = f"Total Alerts: {total_alerts}\n"

    # Severity breakdown
    summary += "\nBy Severity:\n"
    for severity, count in severity_counts.items():
        if count > 0:
            summary += f"  {severity.capitalize()}: {count}\n"

    summary += "\nBy State:\n"
    for state, count in state_counts.items():
        if count > 0:
            summary += f"  {state.capitalize()}: {count}\n"

    if include_clusters and cluster_counts:
        summary += "\nBy Cluster:\n"
        sorted_clusters = sorted(
            cluster_counts.items(), key=lambda x: x[1], reverse=True
        )
        for cluster, count in sorted_clusters:
            summary += f"  {cluster}: {count}\n"

    return summary


def filter_alerts_by_cluster(alerts_data, cluster_name):
    """Filter alerts data to only include alerts from a specific cluster"""
    filtered_grids = []

    for grid in alerts_data.get("grids", []):
        filtered_groups = []

        for group in grid.get("alertGroups", []):
            filtered_alerts = []

            for alert in group.get("alerts", []):
                # Check if alert belongs to specified cluster
                for am in alert.get("alertmanager", []):
                    if am.get("cluster", "").lower() == cluster_name.lower():
                        filtered_alerts.append(alert)
                        break

            if filtered_alerts:
                # Create a copy of the group with filtered alerts
                filtered_group = group.copy()
                filtered_group["alerts"] = filtered_alerts
                filtered_group["totalAlerts"] = len(filtered_alerts)
                filtered_groups.append(filtered_group)

        if filtered_groups:
            filtered_grid = grid.copy()
            filtered_grid["alertGroups"] = filtered_groups
            filtered_grids.append(filtered_grid)

    # Return filtered data structure
    filtered_data = alerts_data.copy()
    filtered_data["grids"] = filtered_grids
    return filtered_data


def filter_alerts_by_label(alerts_data, label_name, label_value):
    """Filter alerts data to only include alerts whose group, shared, or alert
    labels match the given label name/value. Both name and value comparisons
    are case-insensitive.

    Karma deduplicates labels common to every alert in a group into
    ``group.shared.labels`` (severity is the canonical example), so a match
    there counts as a match for every alert in the group.

    Karma cuts each group to ``group_limit`` alerts before this filter runs,
    so alerts that were held back are never checked against the label. The
    result keeps ``totalAlerts`` as Karma reported it when the group's own
    labels match, because every held-back alert then matches too. A group
    whose own labels carry the label with another value is skipped: its
    held-back alerts cannot match. Otherwise the held-back alerts cannot be
    checked (Karma computes shared labels over the returned alerts only), so
    they are counted per alertname in ``labelFilterUnchecked``. A group with
    no fetched match is dropped from the result but still counted there.
    """
    target_name = label_name.lower()
    target_value = label_value.lower()

    def _lookup(label_dict: dict) -> str:
        for k, v in label_dict.items():
            if k.lower() == target_name:
                return v.lower()
        return ""

    filtered_grids = []
    unchecked: dict[str, int] = {}

    for grid in alerts_data.get("grids", []):
        filtered_groups = []

        for group in grid.get("alertGroups", []):
            group_labels_dict = labels_list_to_dict(group.get("labels", []))
            shared_labels_dict = labels_list_to_dict(
                group.get("shared", {}).get("labels", [])
            )
            group_defines_label = any(
                k.lower() == target_name for k in group_labels_dict
            )
            group_label_match = _lookup(group_labels_dict) == target_value
            group_match = (
                group_label_match or _lookup(shared_labels_dict) == target_value
            )

            fetched = group.get("alerts", [])
            filtered_alerts = []
            for alert in fetched:
                alert_labels_dict = labels_list_to_dict(alert.get("labels", []))
                alert_match = _lookup(alert_labels_dict) == target_value
                if group_match or alert_match:
                    filtered_alerts.append(alert)

            held_back = max(group.get("totalAlerts", len(fetched)) - len(fetched), 0)
            if held_back and not group_defines_label:
                name = group_labels_dict.get("alertname", "unknown")
                unchecked[name] = unchecked.get(name, 0) + held_back

            # A group that matches on its own labels is kept even when Karma
            # returned none of its alerts, so the held-back ones stay reported
            if filtered_alerts or (group_label_match and held_back):
                filtered_group = group.copy()
                filtered_group["alerts"] = filtered_alerts
                if not group_label_match:
                    filtered_group["totalAlerts"] = len(filtered_alerts)
                filtered_groups.append(filtered_group)

        if filtered_groups:
            filtered_grid = grid.copy()
            filtered_grid["alertGroups"] = filtered_groups
            filtered_grids.append(filtered_grid)

    filtered_data = alerts_data.copy()
    filtered_data["grids"] = filtered_grids
    if unchecked:
        filtered_data["labelFilterUnchecked"] = unchecked
    return filtered_data


def label_filter_error(label_name: str, label_value: str) -> str | None:
    """Return an error message if only one half of a label filter is given."""
    if bool(label_name) != bool(label_value):
        return "label_name and label_value must be given together"
    return None


def apply_label_filter(alerts_data, label_name: str, label_value: str):
    """Limit alerts data to alerts carrying label_name=label_value.

    A no-op when no label filter is set, so tools can call it unconditionally.
    """
    if not label_name:
        return alerts_data
    return filter_alerts_by_label(alerts_data, label_name, label_value)


def silence_matches_label(silence: dict, label_name: str, label_value: str) -> bool:
    """True if the silence would apply to alerts carrying label_name=label_value.

    Only positive matchers count (isEqual true): a negative matcher excludes the
    label rather than selecting it. Regex matchers are anchored, as in
    Alertmanager.
    """
    target_name = label_name.lower()
    for matcher in silence.get("matchers", []):
        if matcher.get("name", "").lower() != target_name:
            continue
        if matcher.get("isEqual", True) is False:
            continue
        value = matcher.get("value", "")
        if matcher.get("isRegex"):
            try:
                if re.fullmatch(value, label_value):
                    return True
            except re.error:
                continue
        elif value.lower() == label_value.lower():
            return True
    return False


def extract_cluster_info(alerts_data):
    """Extract cluster information and alert counts from Karma data"""
    clusters = {}
    cluster_alert_counts = {}

    # Get clusters from upstreams
    upstreams = alerts_data.get("upstreams", {})
    instances = upstreams.get("instances", [])

    for instance in instances:
        cluster_name = instance.get("cluster", "unknown")
        cluster_uri = instance.get("publicURI", "N/A")
        cluster_version = instance.get("version", "N/A")
        cluster_error = instance.get("error", "")

        clusters[cluster_name] = {
            "uri": cluster_uri,
            "version": cluster_version,
            "status": "healthy" if not cluster_error else f"error: {cluster_error}",
            "instance_name": instance.get("name", "N/A"),
        }

    # Count alerts per cluster. An alert is listed once per Alertmanager member
    # that reports it, so a multi-member (HA) cluster must count it only once.
    grids = alerts_data.get("grids", [])
    for grid in grids:
        for group in grid.get("alertGroups", []):
            for alert in group.get("alerts", []):
                seen_clusters: set[str] = set()
                for am in alert.get("alertmanager", []):
                    cluster = am.get("cluster", "unknown")
                    if cluster not in seen_clusters:
                        seen_clusters.add(cluster)
                        cluster_alert_counts[cluster] = (
                            cluster_alert_counts.get(cluster, 0) + 1
                        )

    return clusters, cluster_alert_counts


def extract_annotations(alert):
    """Extract annotations from alert object"""
    annotations = {}
    for annotation in alert.get("annotations", []):
        annotations[annotation.get("name", "")] = annotation.get("value", "")
    return annotations


@mcp.tool()
async def check_karma() -> str:
    """Check connection to Karma server"""
    try:
        async with karma_client() as client:
            response = await client.get(f"{KARMA_URL}/health")
            if response.status_code == 200:
                return f"✓ Karma is running at {KARMA_URL}"
            else:
                return f"⚠ Karma responded with code {response.status_code}"
    except Exception as e:
        return f"✗ Error connecting to Karma: {str(e)}"


@mcp.tool()
async def list_alerts(
    group_limit: int = DEFAULT_GROUP_LIMIT, label_name: str = "", label_value: str = ""
) -> str:
    """List all active alerts in Karma.

    Args:
        label_name: Optional label to filter by (e.g. 'team'). Use together
            with label_value.
        label_value: Value the label must have (e.g. 'platform').
        group_limit: Maximum alerts to return per alert group. Bump
            this when a group has more than 50 alerts and the listing
            is being truncated.
    """
    if error := label_filter_error(label_name, label_value):
        return error

    data, error = await fetch_karma_alerts(group_limit=group_limit)
    if error:
        return error
    data = apply_label_filter(data, label_name, label_value)

    # Process alerts using utility functions
    total_alerts = 0
    alert_text = ""

    grids = data.get("grids", [])
    for grid in grids:
        for group in grid.get("alertGroups", []):
            alerts = group.get("alerts", [])
            total_alerts += len(alerts)

            display_limit = 10  # Show max 10 alerts per group
            for alert in alerts[:display_limit]:
                metadata = extract_alert_metadata(group, alert)

                alert_text += f"• {metadata['alertname']}\n"
                alert_text += f"  Severity: {metadata['severity']}\n"
                alert_text += f"  State: {metadata['state']}\n"
                alert_text += f"  Namespace: {metadata['namespace']}\n\n"

            if len(alerts) > display_limit:
                name = extract_alert_metadata(group, alerts[0])["alertname"]
                alert_text += (
                    f"  ... and {len(alerts) - display_limit} more {name} alerts\n\n"
                )

    if total_alerts == 0:
        return "No active alerts"

    alert_text = f"Found {total_alerts} alerts:\n\n" + alert_text
    return alert_text


@mcp.tool()
async def get_alerts_summary(
    group_limit: int = DEFAULT_GROUP_LIMIT, label_name: str = "", label_value: str = ""
) -> str:
    """Get a summary of alerts grouped by severity and state.

    Args:
        label_name: Optional label to filter by (e.g. 'team'). Use together
            with label_value.
        label_value: Value the label must have (e.g. 'platform').
        group_limit: Maximum alerts to return per alert group when
            fetching from Karma. Affects the counts in the summary.
    """
    if error := label_filter_error(label_name, label_value):
        return error

    data, error = await fetch_karma_alerts(group_limit=group_limit)
    if error:
        return error
    data = apply_label_filter(data, label_name, label_value)

    # Use the centralized summary function
    summary = format_alert_summary(data, include_clusters=True)

    # Add top alert types section
    alert_type_counts = {}
    grids = data.get("grids", [])
    for grid in grids:
        for group in grid.get("alertGroups", []):
            alertname = extract_label_value(
                group.get("labels", []), "alertname", "Unknown"
            )
            alert_count = len(group.get("alerts", []))
            alert_type_counts[alertname] = (
                alert_type_counts.get(alertname, 0) + alert_count
            )

    # Add top alert types to summary
    if alert_type_counts:
        summary += "\n🔝 Top Alert Types:\n"
        top_alerts = sorted(
            alert_type_counts.items(), key=lambda x: x[1], reverse=True
        )[:10]
        for alertname, count in top_alerts:
            summary += f"  • {alertname}: {count}\n"

    return summary


@mcp.tool()
async def list_clusters(group_limit: int = DEFAULT_GROUP_LIMIT) -> str:
    """List all available Kubernetes clusters in Karma.

    Args:
        group_limit: Maximum alerts to return per alert group when
            scanning for cluster names. Clusters only known via
            alerts beyond the limit will be missed; bump if a
            cluster you expect is missing from the output.
    """
    data, error = await fetch_karma_alerts(group_limit=group_limit)
    if error:
        return error

    clusters, cluster_alert_counts = extract_cluster_info(data)

    # Format output
    result = "🏢 Available Kubernetes Clusters\n"
    result += "=" * 50 + "\n\n"

    for cluster_name, info in sorted(clusters.items()):
        alert_count = cluster_alert_counts.get(cluster_name, 0)
        status_icon = "✅" if "healthy" in info["status"] else "❌"

        result += f"📋 {cluster_name}\n"
        result += f"   Instance: {info['instance_name']}\n"
        result += f"   Status: {status_icon} {info['status']}\n"
        result += f"   Alertmanager: {info['version']}\n"
        result += f"   Active Alerts: {alert_count}\n"
        result += f"   URI: {info['uri']}\n\n"

    result += "📊 Summary:\n"
    result += f"   Total Clusters: {len(clusters)}\n"
    result += f"   Total Alert Instances: {sum(cluster_alert_counts.values())}"

    return result


@mcp.tool()
async def list_alerts_by_cluster(
    cluster_name: str, group_limit: int = DEFAULT_GROUP_LIMIT
) -> str:
    """List alerts filtered by specific cluster

    Args:
        cluster_name: Name of the cluster to filter by (e.g., 'teddy-prod', 'edge-prod')
        group_limit: Maximum alerts to return per alert group. Bump
            when a group has more than 50 alerts in the cluster and
            the listing is being truncated.
    """
    data, error = await fetch_karma_alerts(group_limit=group_limit)
    if error:
        return error

    # Use utility function to filter by cluster
    filtered_data = filter_alerts_by_cluster(data, cluster_name)

    # Count filtered alerts
    total_alerts = 0
    grids = filtered_data.get("grids", [])
    for grid in grids:
        for group in grid.get("alertGroups", []):
            total_alerts += len(group.get("alerts", []))

    if total_alerts == 0:
        return f"No alerts found for cluster: {cluster_name}"

    # Format output using utility functions
    result = f"🏢 Alerts in cluster '{cluster_name}'\n"
    result += "=" * 50 + "\n\n"
    result += f"Found {total_alerts} alerts:\n\n"

    counter = 1
    for grid in grids:
        for group in grid.get("alertGroups", []):
            for alert in group.get("alerts", []):
                metadata = extract_alert_metadata(group, alert)

                result += f"{counter:2d}. {metadata['alertname']}\n"
                result += f"    Severity: {metadata['severity']}\n"
                result += f"    State: {metadata['state']}\n"
                result += f"    Namespace: {metadata['namespace']}\n"
                result += f"    Cluster: {metadata['cluster']}\n"

                # Add instance if available
                instance = extract_label_value(alert.get("labels", []), "instance")
                if instance != "unknown":
                    result += f"    Instance: {instance}\n"

                result += "\n"
                counter += 1

    return result


@mcp.tool()
async def list_alerts_by_label(
    label_name: str,
    label_value: str,
    cluster_filter: str = "",
    group_limit: int = DEFAULT_GROUP_LIMIT,
) -> str:
    """List alerts whose group or alert labels match a key/value pair.

    Generic label-based filter. Matches against both group labels (which
    apply to every alert in the group) and per-alert labels. Value
    comparison is case-insensitive. Useful for ownership labels
    (``team``, ``owner``, ``squad``), routing labels, or any other
    custom label your alerts carry.

    Args:
        label_name: Label key to match (e.g., 'team', 'owner', 'service').
        label_value: Label value to match (e.g., 'platform', 'infra').
        cluster_filter: Optional cluster name to scope the search to a
            single cluster (e.g., 'teddy-prod'). Empty string means all
            clusters.
        group_limit: Maximum alerts to return per alert group. Bump
            when a matching group has more than 50 alerts and the
            listing is being truncated.
    """
    data, error = await fetch_karma_alerts(group_limit=group_limit)
    if error:
        return error

    if cluster_filter:
        data = filter_alerts_by_cluster(data, cluster_filter)

    filtered_data = filter_alerts_by_label(data, label_name, label_value)

    total_alerts = 0
    grids = filtered_data.get("grids", [])
    for grid in grids:
        for group in grid.get("alertGroups", []):
            total_alerts += len(group.get("alerts", []))

    scope = f" in cluster '{cluster_filter}'" if cluster_filter else ""

    if total_alerts == 0:
        return f"No alerts found for {label_name}={label_value}{scope}"

    result = f"🏷️  Alerts where {label_name}='{label_value}'{scope}\n"
    result += "=" * 50 + "\n\n"
    result += f"Found {total_alerts} alerts:\n\n"

    counter = 1
    for grid in grids:
        for group in grid.get("alertGroups", []):
            for alert in group.get("alerts", []):
                metadata = extract_alert_metadata(group, alert)

                result += f"{counter:2d}. {metadata['alertname']}\n"
                result += f"    Severity: {metadata['severity']}\n"
                result += f"    State: {metadata['state']}\n"
                result += f"    Namespace: {metadata['namespace']}\n"
                result += f"    Cluster: {metadata['cluster']}\n"

                instance = extract_label_value(alert.get("labels", []), "instance")
                if instance != "unknown":
                    result += f"    Instance: {instance}\n"

                result += "\n"
                counter += 1

    return result


@mcp.tool()
async def get_alert_details(
    alert_name: str,
    group_limit: int = DEFAULT_GROUP_LIMIT,
    label_name: str = "",
    label_value: str = "",
) -> str:
    """Get detailed information about a specific alert

    Args:
        alert_name: Name of the alert to get details for
        label_name: Optional label to filter by (e.g. 'team'). Use together
            with label_value.
        label_value: Value the label must have (e.g. 'platform').
        group_limit: Maximum alerts to return per alert group. Bump
            when the alert has more than 50 instances and the
            listing is being truncated.
    """
    if error := label_filter_error(label_name, label_value):
        return error

    data, error = await fetch_karma_alerts(group_limit=group_limit)
    if error:
        return error
    data = apply_label_filter(data, label_name, label_value)

    # Find matching alerts
    matching_alerts = []
    grids = data.get("grids", [])

    for grid in grids:
        for group in grid.get("alertGroups", []):
            alertname = extract_label_value(group.get("labels", []), "alertname")

            if alertname.lower() == alert_name.lower():
                for alert in group.get("alerts", []):
                    matching_alerts.append({"alert": alert, "group": group})

    if not matching_alerts:
        return f"No alert found with name: {alert_name}"

    # Format alert details
    details = f"🔍 Found {len(matching_alerts)} instance(s) of {alert_name}:\n\n"

    for i, item in enumerate(matching_alerts, 1):
        alert = item["alert"]
        group = item["group"]

        metadata = extract_alert_metadata(group, alert)
        annotations = extract_annotations(alert)

        details += f"📋 Instance {i}:\n"
        details += f"  State: {metadata['state']}\n"
        details += f"  Severity: {metadata['severity']}\n"
        details += f"  Namespace: {metadata['namespace']}\n"
        details += f"  Cluster: {metadata['cluster']}\n"

        # Add instance if available
        instance = extract_label_value(alert.get("labels", []), "instance")
        if instance != "unknown":
            details += f"  Instance: {instance}\n"

        # Add annotations
        if "description" in annotations:
            description = annotations["description"]
            if len(description) > 200:
                description = description[:200] + "..."
            details += f"  Description: {description}\n"

        if "summary" in annotations:
            details += f"  Summary: {annotations['summary']}\n"

        details += "\n"

    return details


@mcp.tool()
async def list_active_alerts(
    group_limit: int = DEFAULT_GROUP_LIMIT, label_name: str = "", label_value: str = ""
) -> str:
    """List only active (non-suppressed) alerts.

    Args:
        label_name: Optional label to filter by (e.g. 'team'). Use together
            with label_value.
        label_value: Value the label must have (e.g. 'platform').
        group_limit: Maximum alerts to return per alert group. Bump
            when a group has more than 50 active alerts and the
            listing is being truncated.
    """
    if error := label_filter_error(label_name, label_value):
        return error

    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                headers={"Content-Type": "application/json"},
                json={"defaultGroupLimit": group_limit},
            )

            if response.status_code == 200:
                data = response.json()
                data = apply_label_filter(data, label_name, label_value)

                active_alerts = []
                # Alerts Karma held back per alertname because of group_limit
                not_fetched: dict[str, int] = {}
                grids = data.get("grids", [])

                for grid in grids:
                    for group in grid.get("alertGroups", []):
                        group_alerts = group.get("alerts", [])
                        hidden = group.get("totalAlerts", len(group_alerts)) - len(
                            group_alerts
                        )

                        for alert in group_alerts:
                            # Only include active alerts (not suppressed)
                            if alert.get("state", "unknown").lower() != "active":
                                continue

                            # Karma moves labels common to a whole group onto the
                            # group, so read namespace/instance from all three levels
                            metadata = extract_alert_metadata(group, alert)
                            labels = {
                                **labels_list_to_dict(group.get("labels", [])),
                                **labels_list_to_dict(
                                    group.get("shared", {}).get("labels", [])
                                ),
                                **labels_list_to_dict(alert.get("labels", [])),
                            }
                            active_alerts.append(
                                {
                                    "name": metadata["alertname"],
                                    "severity": metadata["severity"],
                                    "cluster": metadata["cluster"],
                                    "namespace": metadata["namespace"],
                                    "instance": labels.get("instance", "N/A"),
                                }
                            )

                        if hidden > 0:
                            name = labels_list_to_dict(group.get("labels", [])).get(
                                "alertname", "unknown"
                            )
                            not_fetched[name] = not_fetched.get(name, 0) + hidden

                # Reported independently of the active list: held-back alerts may
                # be in any state, including names with no active alert fetched
                omitted_note = ""
                if not_fetched:
                    active_names = {alert["name"] for alert in active_alerts}
                    omitted_note = (
                        f"\n⚠️ {sum(not_fetched.values())} alerts (any state) were not "
                        f"fetched because groups exceeded group_limit={group_limit}; "
                        "raise group_limit to see them."
                    )
                    for name in sorted(set(not_fetched) - active_names):
                        omitted_note += (
                            f"\n   • {name}: {not_fetched[name]} not fetched"
                        )

                # With a label filter, alerts held back inside groups that did not
                # match on the group's own labels cannot be checked against it
                unchecked = data.get("labelFilterUnchecked", {})
                if unchecked:
                    omitted_note += (
                        f"\n⚠️ {sum(unchecked.values())} alerts (any state) were not fetched "
                        f"because groups exceeded group_limit={group_limit}, and "
                        f"their labels could not be checked against "
                        f"{label_name}={label_value}; raise group_limit to see "
                        "whether they match."
                    )
                    for name in sorted(unchecked):
                        omitted_note += f"\n   • {name}: {unchecked[name]} not fetched"

                if not active_alerts:
                    return "No active alerts found." + omitted_note

                # Format output
                result = "Active Alerts (Non-Suppressed)\n"
                result += "=" * 50 + "\n\n"

                # Group by alert name
                alert_groups: dict[str, list] = {}
                for alert in active_alerts:
                    alert_groups.setdefault(alert["name"], []).append(alert)

                for alertname, alerts in sorted(alert_groups.items()):
                    result += f"🔥 {alertname} ({len(alerts)} instance{'s' if len(alerts) > 1 else ''})\n"
                    result += f"   Severity: {alerts[0]['severity']}\n"

                    # Show details for each instance
                    for alert in alerts[:5]:  # Limit to 5 instances to avoid clutter
                        result += f"   • {alert['cluster']} / {alert['namespace']}: {alert['instance']}\n"

                    if len(alerts) > 5:
                        result += f"   • ... and {len(alerts) - 5} more\n"

                    if not_fetched.get(alertname):
                        result += f"   ⚠️ {not_fetched[alertname]} more not fetched (group_limit={group_limit})\n"

                    result += "\n"

                result += f"Total Active Alerts: {len(active_alerts)}" + omitted_note
                return result
            else:
                return f"Error fetching alerts: code {response.status_code}"

    except Exception as e:
        return f"Error connecting to Karma: {str(e)}"


@mcp.tool()
async def list_suppressed_alerts(
    group_limit: int = DEFAULT_GROUP_LIMIT, label_name: str = "", label_value: str = ""
) -> str:
    """List only suppressed alerts.

    Args:
        label_name: Optional label to filter by (e.g. 'team'). Use together
            with label_value.
        label_value: Value the label must have (e.g. 'platform').
        group_limit: Maximum alerts to return per alert group. Bump
            when a group has more than 50 suppressed alerts and the
            listing is being truncated.
    """
    if error := label_filter_error(label_name, label_value):
        return error

    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                headers={"Content-Type": "application/json"},
                json={"defaultGroupLimit": group_limit},
            )

            if response.status_code == 200:
                data = response.json()
                data = apply_label_filter(data, label_name, label_value)

                suppressed_alerts = []
                grids = data.get("grids", [])

                for grid in grids:
                    for group in grid.get("alertGroups", []):
                        # Get group labels (contains alertname)
                        group_labels_dict = labels_list_to_dict(group.get("labels", []))
                        shared_labels_dict = labels_list_to_dict(
                            group.get("shared", {}).get("labels", [])
                        )

                        alertname = group_labels_dict.get("alertname", "unknown")

                        for alert in group.get("alerts", []):
                            alert_state = alert.get("state", "unknown")

                            # Only include suppressed alerts
                            if alert_state.lower() == "suppressed":
                                # Convert alert labels to dict
                                alert_labels_dict = labels_list_to_dict(
                                    alert.get("labels", [])
                                )

                                suppressed_alerts.append(
                                    {
                                        "name": alertname,
                                        "state": alert_state,
                                        "severity": resolve_severity(
                                            group_labels_dict,
                                            alert_labels_dict,
                                            shared_labels_dict,
                                        ),
                                        "namespace": alert_labels_dict.get(
                                            "namespace", "N/A"
                                        ),
                                        "instance": alert_labels_dict.get(
                                            "instance", "N/A"
                                        ),
                                        "starts_at": alert.get("startsAt", "N/A"),
                                    }
                                )

                if not suppressed_alerts:
                    return "No suppressed alerts found."

                # Format output
                result = "Suppressed Alerts\n"
                result += "=" * 50 + "\n\n"

                # Group by alert name
                alert_groups = {}
                for alert in suppressed_alerts:
                    name = alert["name"]
                    if name not in alert_groups:
                        alert_groups[name] = []
                    alert_groups[name].append(alert)

                for alertname, alerts in sorted(alert_groups.items()):
                    result += f"🔕 {alertname} ({len(alerts)} instance{'s' if len(alerts) > 1 else ''})\n"
                    result += f"   Severity: {alerts[0]['severity']}\n"

                    # Show details for each instance
                    for alert in alerts[:5]:  # Limit to 5 instances to avoid clutter
                        result += f"   • {alert['instance']} ({alert['namespace']})\n"

                    if len(alerts) > 5:
                        result += f"   • ... and {len(alerts) - 5} more\n"

                    result += "\n"

                result += f"Total Suppressed Alerts: {len(suppressed_alerts)}"
                return result
            else:
                return f"Error fetching alerts: code {response.status_code}"

    except Exception as e:
        return f"Error connecting to Karma: {str(e)}"


@mcp.tool()
async def get_alerts_by_state(
    state: str,
    group_limit: int = DEFAULT_GROUP_LIMIT,
    label_name: str = "",
    label_value: str = "",
) -> str:
    """Get alerts filtered by state (active, suppressed, or all).

    Args:
        state: One of "active", "suppressed", or "all".
        label_name: Optional label to filter by (e.g. 'team'). Use together
            with label_value.
        label_value: Value the label must have (e.g. 'platform').
        group_limit: Maximum alerts to return per alert group. Bump
            when a group has more than 50 alerts and the listing is
            being truncated.
    """
    valid_states = ["active", "suppressed", "all"]

    if state.lower() not in valid_states:
        return f"Invalid state '{state}'. Valid options: {', '.join(valid_states)}"

    if state.lower() == "active":
        return await list_active_alerts(
            group_limit=group_limit,
            label_name=label_name,
            label_value=label_value,
        )
    elif state.lower() == "suppressed":
        return await list_suppressed_alerts(
            group_limit=group_limit,
            label_name=label_name,
            label_value=label_value,
        )
    else:  # all
        return await list_alerts(
            group_limit=group_limit,
            label_name=label_name,
            label_value=label_value,
        )


@mcp.tool()
async def get_alert_details_multi_cluster(
    alert_name: str,
    cluster_filter: str = "",
    group_limit: int = DEFAULT_GROUP_LIMIT,
    label_name: str = "",
    label_value: str = "",
) -> str:
    """Get detailed information about a specific alert across multiple clusters

    Args:
        alert_name: Name of the alert to search for (e.g., 'KubePodCrashLooping')
        cluster_filter: Optional cluster name filter. If empty, searches all clusters.
        label_name: Optional label to filter by (e.g. 'team'). Use together
            with label_value.
        label_value: Value the label must have (e.g. 'platform').
        group_limit: Maximum alerts to return per alert group. Bump
            when the alert has more than 50 instances per cluster
            and the listing is being truncated.
    """
    if error := label_filter_error(label_name, label_value):
        return error

    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                headers={"Content-Type": "application/json"},
                json={"defaultGroupLimit": group_limit},
            )

            if response.status_code == 200:
                data = response.json()
                data = apply_label_filter(data, label_name, label_value)

                matching_alerts = []
                cluster_stats = {}
                grids = data.get("grids", [])

                for grid in grids:
                    for group in grid.get("alertGroups", []):
                        # Get group labels (contains alertname)
                        group_labels_dict = labels_list_to_dict(group.get("labels", []))
                        shared_labels_dict = labels_list_to_dict(
                            group.get("shared", {}).get("labels", [])
                        )

                        # Check if this group matches the alert name
                        if (
                            group_labels_dict.get("alertname", "").lower()
                            == alert_name.lower()
                        ):
                            for alert in group.get("alerts", []):
                                # Get alert labels
                                alert_labels_dict = labels_list_to_dict(
                                    alert.get("labels", [])
                                )

                                # Get cluster information
                                alertmanagers = alert.get("alertmanager", [])
                                for am in alertmanagers:
                                    cluster = am.get("cluster", "unknown")

                                    # Apply cluster filter if specified
                                    if (
                                        cluster_filter
                                        and cluster_filter.lower()
                                        not in cluster.lower()
                                    ):
                                        continue

                                    # Track cluster stats
                                    if cluster not in cluster_stats:
                                        cluster_stats[cluster] = {
                                            "total": 0,
                                            "active": 0,
                                            "suppressed": 0,
                                        }

                                    cluster_stats[cluster]["total"] += 1
                                    state = alert.get("state", "unknown").lower()
                                    if state in cluster_stats[cluster]:
                                        cluster_stats[cluster][state] += 1

                                    # Get annotations
                                    annotations_dict = {}
                                    for annotation in alert.get("annotations", []):
                                        annotations_dict[annotation.get("name", "")] = (
                                            annotation.get("value", "")
                                        )

                                    matching_alerts.append(
                                        {
                                            "alert_name": group_labels_dict.get(
                                                "alertname", "unknown"
                                            ),
                                            "cluster": cluster,
                                            "state": alert.get("state", "unknown"),
                                            "severity": resolve_severity(
                                                group_labels_dict,
                                                alert_labels_dict,
                                                shared_labels_dict,
                                            ),
                                            "namespace": alert_labels_dict.get(
                                                "namespace", "N/A"
                                            ),
                                            "instance": alert_labels_dict.get(
                                                "instance", "N/A"
                                            ),
                                            "pod": alert_labels_dict.get("pod", "N/A"),
                                            "container": alert_labels_dict.get(
                                                "container", "N/A"
                                            ),
                                            "starts_at": alert.get("startsAt", "N/A"),
                                            "alertmanager_name": am.get("name", "N/A"),
                                            "annotations": annotations_dict,
                                            "labels": alert_labels_dict,
                                        }
                                    )
                                    break  # Found in this cluster

                if not matching_alerts:
                    filter_text = (
                        f" in cluster '{cluster_filter}'"
                        if cluster_filter
                        else " across all clusters"
                    )
                    return f"No instances of alert '{alert_name}' found{filter_text}"

                # Format output
                filter_text = (
                    f" in cluster '{cluster_filter}'"
                    if cluster_filter
                    else " (multi-cluster search)"
                )
                result = f"Alert Details: '{alert_name}'{filter_text}\n"
                result += "=" * 60 + "\n\n"

                # Overall summary
                result += "📊 Summary:\n"
                result += f"   Alert Name: {alert_name}\n"
                severity = (
                    matching_alerts[0]["severity"] if matching_alerts else "unknown"
                )
                result += f"   Severity: {severity}\n"
                result += f"   Total Instances: {len(matching_alerts)}\n"
                result += f"   Clusters Affected: {len(cluster_stats)}\n\n"

                # Cluster breakdown
                result += "📈 Cluster Breakdown:\n"
                for cluster, stats in sorted(cluster_stats.items()):
                    result += f"   {cluster}: {stats['total']} instances "
                    result += f"({stats.get('active', 0)} active, {stats.get('suppressed', 0)} suppressed)\n"
                result += "\n"

                # Group alerts by cluster
                clusters_alerts = {}
                for alert in matching_alerts:
                    cluster = alert["cluster"]
                    if cluster not in clusters_alerts:
                        clusters_alerts[cluster] = []
                    clusters_alerts[cluster].append(alert)

                # Display detailed information per cluster
                for cluster, alerts in sorted(clusters_alerts.items()):
                    result += f"🏗️  Cluster: {cluster}\n"
                    result += "-" * 40 + "\n"

                    for i, alert in enumerate(
                        alerts[:10], 1
                    ):  # Limit to 10 per cluster
                        state_emoji = (
                            "🔥" if alert["state"].lower() == "active" else "🔕"
                        )
                        result += f"  {i}. {state_emoji} {alert['alert_name']}\n"
                        result += f"      State: {alert['state']}\n"
                        result += f"      Started: {alert['starts_at']}\n"

                        if alert["namespace"] != "N/A":
                            result += f"      Namespace: {alert['namespace']}\n"
                        if alert["instance"] != "N/A":
                            result += f"      Instance: {alert['instance']}\n"
                        if alert["pod"] != "N/A":
                            result += f"      Pod: {alert['pod']}\n"
                        if alert["container"] != "N/A":
                            result += f"      Container: {alert['container']}\n"

                        # Show important annotations
                        if "description" in alert["annotations"]:
                            desc = alert["annotations"]["description"]
                            if len(desc) > 150:
                                desc = desc[:150] + "..."
                            result += f"      Description: {desc}\n"
                        if "summary" in alert["annotations"]:
                            result += (
                                f"      Summary: {alert['annotations']['summary']}\n"
                            )

                        # Show key labels (limit to most important ones)
                        important_labels = [
                            "job",
                            "service",
                            "deployment",
                            "statefulset",
                        ]
                        shown_labels = []
                        for label in important_labels:
                            if label in alert["labels"]:
                                shown_labels.append(f"{label}={alert['labels'][label]}")
                        if shown_labels:
                            result += f"      Labels: {', '.join(shown_labels)}\n"

                        result += "\n"

                    if len(alerts) > 10:
                        result += f"      ... and {len(alerts) - 10} more instances\n\n"

                # Final summary
                active_count = sum(
                    1 for a in matching_alerts if a["state"].lower() == "active"
                )
                suppressed_count = sum(
                    1 for a in matching_alerts if a["state"].lower() == "suppressed"
                )
                result += f"📋 Total: {len(matching_alerts)} instance{'s' if len(matching_alerts) != 1 else ''} "
                result += f"({active_count} active, {suppressed_count} suppressed) "
                result += f"across {len(cluster_stats)} cluster{'s' if len(cluster_stats) != 1 else ''}"

                return result
            else:
                return f"Error fetching alerts: code {response.status_code}"

    except Exception as e:
        return f"Error connecting to Karma: {str(e)}"


@mcp.tool()
async def search_alerts_by_container(
    container_name: str,
    cluster_filter: str = "",
    group_limit: int = DEFAULT_GROUP_LIMIT,
) -> str:
    """Search for alerts by container name across multiple clusters

    Args:
        container_name: Name of the container to search for
        cluster_filter: Optional cluster name filter (e.g., 'teddy-prod', 'edge-prod'). If empty, searches all clusters.
        group_limit: Maximum alerts to return per alert group when
            scanning. Bump when a matching group has more than 50
            alerts and matches are being missed.
    """
    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                headers={"Content-Type": "application/json"},
                json={"defaultGroupLimit": group_limit},
            )

            if response.status_code == 200:
                data = response.json()

                matching_alerts = []
                cluster_stats = {}
                grids = data.get("grids", [])

                for grid in grids:
                    for group in grid.get("alertGroups", []):
                        # Get group labels (contains alertname)
                        group_labels_dict = labels_list_to_dict(group.get("labels", []))
                        shared_labels_dict = labels_list_to_dict(
                            group.get("shared", {}).get("labels", [])
                        )

                        alertname = group_labels_dict.get("alertname", "unknown")

                        for alert in group.get("alerts", []):
                            # Convert alert labels to dict
                            alert_labels_dict = labels_list_to_dict(
                                alert.get("labels", [])
                            )

                            # Check if this alert has the container label we're looking for
                            alert_container = alert_labels_dict.get("container", "")

                            if container_name.lower() in alert_container.lower():
                                # Get cluster information
                                alertmanagers = alert.get("alertmanager", [])
                                for am in alertmanagers:
                                    cluster = am.get("cluster", "unknown")

                                    # Apply cluster filter if specified
                                    if (
                                        cluster_filter
                                        and cluster_filter.lower()
                                        not in cluster.lower()
                                    ):
                                        continue

                                    # Track cluster stats
                                    if cluster not in cluster_stats:
                                        cluster_stats[cluster] = {
                                            "total": 0,
                                            "active": 0,
                                            "suppressed": 0,
                                        }

                                    cluster_stats[cluster]["total"] += 1
                                    state = alert.get("state", "unknown").lower()
                                    if state in cluster_stats[cluster]:
                                        cluster_stats[cluster][state] += 1

                                    matching_alerts.append(
                                        {
                                            "alert_name": alertname,
                                            "container": alert_container,
                                            "cluster": cluster,
                                            "state": alert.get("state", "unknown"),
                                            "severity": resolve_severity(
                                                group_labels_dict,
                                                alert_labels_dict,
                                                shared_labels_dict,
                                            ),
                                            "namespace": alert_labels_dict.get(
                                                "namespace", "N/A"
                                            ),
                                            "instance": alert_labels_dict.get(
                                                "instance", "N/A"
                                            ),
                                            "pod": alert_labels_dict.get("pod", "N/A"),
                                            "starts_at": alert.get("startsAt", "N/A"),
                                            "alertmanager_name": am.get("name", "N/A"),
                                        }
                                    )
                                    break  # Found in this cluster, no need to check other alertmanagers

                if not matching_alerts:
                    filter_text = (
                        f" in cluster '{cluster_filter}'"
                        if cluster_filter
                        else " across all clusters"
                    )
                    return (
                        f"No alerts found for container '{container_name}'{filter_text}"
                    )

                # Format output
                filter_text = (
                    f" in cluster '{cluster_filter}'"
                    if cluster_filter
                    else " (multi-cluster search)"
                )
                result = f"Container Alert Search: '{container_name}'{filter_text}\n"
                result += "=" * 60 + "\n\n"

                # Cluster summary
                result += "📊 Cluster Summary:\n"
                for cluster, stats in sorted(cluster_stats.items()):
                    result += f"   {cluster}: {stats['total']} alerts "
                    result += f"({stats.get('active', 0)} active, {stats.get('suppressed', 0)} suppressed)\n"
                result += "\n"

                # Group alerts by cluster and then by alert name
                clusters_alerts = {}
                for alert in matching_alerts:
                    cluster = alert["cluster"]
                    alert_name = alert["alert_name"]

                    if cluster not in clusters_alerts:
                        clusters_alerts[cluster] = {}
                    if alert_name not in clusters_alerts[cluster]:
                        clusters_alerts[cluster][alert_name] = []
                    clusters_alerts[cluster][alert_name].append(alert)

                # Display alerts grouped by cluster
                for cluster, alert_groups in sorted(clusters_alerts.items()):
                    result += f"🏗️  Cluster: {cluster}\n"
                    result += "-" * 40 + "\n"

                    for alert_name, alerts in sorted(alert_groups.items()):
                        # Count states for this alert type
                        state_counts = {"active": 0, "suppressed": 0}
                        for alert in alerts:
                            state = alert["state"].lower()
                            if state in state_counts:
                                state_counts[state] += 1

                        state_emoji = "🔥" if state_counts["active"] > 0 else "🔕"
                        result += f"  {state_emoji} {alert_name} ({len(alerts)} instance{'s' if len(alerts) > 1 else ''})\n"
                        result += f"      Severity: {alerts[0]['severity']}\n"
                        result += f"      States: {state_counts['active']} active, {state_counts['suppressed']} suppressed\n"

                        # Show container instances (limit to avoid clutter)
                        containers_shown = set()
                        for alert in alerts[:8]:  # Limit to 8 instances
                            container_info = (
                                f"{alert['container']} ({alert['namespace']})"
                            )
                            if container_info not in containers_shown:
                                state_icon = (
                                    "🔥" if alert["state"].lower() == "active" else "🔕"
                                )
                                result += f"      {state_icon} Container: {alert['container']}\n"
                                result += f"         Namespace: {alert['namespace']}\n"
                                if alert["pod"] != "N/A":
                                    result += f"         Pod: {alert['pod']}\n"
                                if alert["instance"] != "N/A":
                                    result += (
                                        f"         Instance: {alert['instance']}\n"
                                    )
                                result += "\n"
                                containers_shown.add(container_info)

                        if len(alerts) > 8:
                            result += f"      ... and {len(alerts) - len(containers_shown)} more instances\n"

                    result += "\n"

                # Final summary
                total_alerts = len(matching_alerts)
                total_clusters = len(cluster_stats)
                result += f"📋 Total: {total_alerts} alert instance{'s' if total_alerts != 1 else ''} "
                result += f"across {total_clusters} cluster{'s' if total_clusters != 1 else ''}"

                return result
            else:
                return f"Error fetching alerts: code {response.status_code}"

    except Exception as e:
        return f"Error connecting to Karma: {str(e)}"


@mcp.tool()
async def list_silences(
    cluster: str = "", label_name: str = "", label_value: str = ""
) -> str:
    """List all active silences across clusters or for a specific cluster

    Args:
        cluster: Optional cluster name to filter silences (e.g., 'teddy-prod')
        label_name: Optional label; only silences whose matchers select
            label_name=label_value are listed (e.g. 'team' and 'platform').
            Use together with label_value.
        label_value: Value the label must have (e.g. 'platform').

    Returns:
        Formatted list of active silences with details
    """
    if error := label_filter_error(label_name, label_value):
        return error

    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                json={},
                headers={"Content-Type": "application/json"},
                timeout=10.0,
            )

            if response.status_code == 200:
                data = response.json()
                silences = data.get("silences", {})

                if not silences:
                    return "No active silences found"

                # Filter by cluster if specified
                if cluster:
                    cluster_lower = cluster.lower()
                    filtered_silences = {}
                    for cluster_name, cluster_silences in silences.items():
                        if cluster_lower in cluster_name.lower():
                            filtered_silences[cluster_name] = cluster_silences
                    silences = filtered_silences

                    if not silences:
                        return f"No active silences found for cluster: {cluster}"

                if label_name:
                    silences = {
                        cluster_name: {
                            sid: silence
                            for sid, silence in cluster_silences.items()
                            if silence_matches_label(silence, label_name, label_value)
                        }
                        for cluster_name, cluster_silences in silences.items()
                    }
                    if not any(silences.values()):
                        return (
                            f"No active silences found for {label_name}={label_value}"
                        )

                # Format output
                result = f"Active Silences{f' in {cluster}' if cluster else ''}\n"
                result += "=" * 50 + "\n\n"

                total_count = 0
                for cluster_name, cluster_silences in silences.items():
                    if cluster_silences:
                        result += f"📍 Cluster: {cluster_name}\n"
                        result += f"   Silences: {len(cluster_silences)}\n\n"

                        for silence_id, silence in list(cluster_silences.items())[
                            :5
                        ]:  # Limit to 5 per cluster
                            total_count += 1
                            result += f"  🔕 Silence ID: {silence_id[:8]}...\n"
                            result += f"     Created by: {silence.get('createdBy', 'unknown')}\n"
                            result += f"     Comment: {silence.get('comment', 'No comment')}\n"
                            result += (
                                f"     Starts: {silence.get('startsAt', 'unknown')}\n"
                            )
                            result += f"     Ends: {silence.get('endsAt', 'unknown')}\n"

                            # Show matchers
                            matchers = silence.get("matchers", [])
                            if matchers:
                                result += "     Matchers:\n"
                                for matcher in matchers[:3]:  # Show first 3 matchers
                                    name = matcher.get("name", "")
                                    value = matcher.get("value", "")
                                    if len(value) > 50:
                                        value = value[:47] + "..."
                                    result += f"       - {name}: {value}\n"
                                if len(matchers) > 3:
                                    result += f"       ... and {len(matchers) - 3} more matchers\n"
                            result += "\n"

                        if len(cluster_silences) > 5:
                            result += f"   ... and {len(cluster_silences) - 5} more silences\n\n"

                result += f"\n📊 Total: {total_count} active silence{'s' if total_count != 1 else ''}"
                return result
            else:
                return f"Error fetching silences: code {response.status_code}"

    except Exception as e:
        return f"Error connecting to Karma: {str(e)}"


# Longest silence create_silence will set, so a mistyped duration cannot mute
# an alert for months
SILENCE_MAX_DURATION = timedelta(days=7)
SILENCE_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE
)
SILENCE_WRITES_OFF = (
    "Silence changes are disabled on this server (KARMA_SILENCE_WRITES=off). "
    "Nothing was changed; use the Karma UI or Alertmanager instead."
)


def silence_writes_enabled() -> bool:
    """Silence writes are attempted unless KARMA_SILENCE_WRITES=off."""
    return os.getenv("KARMA_SILENCE_WRITES", "auto").strip().lower() != "off"


def parse_silence_duration(duration: str) -> timedelta | str:
    """Parse '30m', '2h' or '1d'. Returns an error message on bad input."""
    match = re.fullmatch(r"(\d+)([mhd])", duration.strip().lower())
    if not match:
        return "Invalid duration format. Use format like '2h', '30m', or '1d'"
    amount, unit = int(match.group(1)), match.group(2)
    unit_name = {"m": "minutes", "h": "hours", "d": "days"}[unit]
    try:
        delta = timedelta(**{unit_name: amount})
    except OverflowError:
        delta = timedelta.max
    if delta <= timedelta(0):
        return "Duration must be greater than zero"
    if delta > SILENCE_MAX_DURATION:
        return (
            f"Duration {duration} is longer than the maximum of "
            f"{SILENCE_MAX_DURATION.days} days; use a shorter silence"
        )
    return delta


def parse_silence_matchers(matchers: str) -> list[dict] | str:
    """Parse 'key=value,key2=value2' into exact-match matchers.

    A malformed part is an error rather than skipped: dropping a matcher would
    make the silence cover more alerts than asked for.
    """
    parsed = []
    for part in (p.strip() for p in matchers.split(",")):
        if not part:
            continue
        key, sep, value = part.partition("=")
        key, value = key.strip(), value.strip()
        if (
            not sep
            or not key
            or not value
            or key.endswith(("!", "~"))
            or (value.startswith("~"))
        ):
            return (
                f"Invalid matcher '{part}'. Use 'key=value' pairs separated by "
                "commas; only exact matches are supported"
            )
        parsed.append({"name": key, "value": value, "isRegex": False, "isEqual": True})
    return parsed


def find_alertmanager_upstream(upstreams: list, cluster: str):
    """Pick the one Alertmanager upstream a silence change should go to.

    Tries the upstream name, then its cluster, then a substring of either, and
    stops at the first step that matches. Returns (upstream, None), or
    (None, error) when nothing matches or the name is ambiguous (several
    Alertmanagers can share one cluster name).
    """
    wanted = cluster.strip().lower()
    if not wanted:
        return None, "A cluster (Alertmanager name) is required"
    steps = (
        lambda u: u.get("name", "").lower() == wanted,
        lambda u: u.get("cluster", "").lower() == wanted,
        lambda u: (
            wanted in u.get("name", "").lower()
            or wanted in u.get("cluster", "").lower()
        ),
    )
    for matches in steps:
        found = [u for u in upstreams if matches(u)]
        if len(found) == 1:
            return found[0], None
        if len(found) > 1:
            names = ", ".join(sorted(u.get("name", "?") for u in found))
            return None, (
                f"'{cluster}' matches several Alertmanagers ({names}); "
                "use the exact name of one of them"
            )
    return None, f"Could not find Alertmanager for cluster: {cluster}"


def alertmanager_write_base(upstream: dict) -> tuple[str | None, str | None]:
    """Return (base URL of the Alertmanager API through Karma, error).

    Karma proxies each Alertmanager under a relative path (``uri``). Anything
    else (an absolute URI, which means Karma's proxy is off, or a read-only
    upstream) is not written to, and the reason is returned instead.
    """
    name = upstream.get("name", "unknown")
    if upstream.get("readonly"):
        return None, f"Alertmanager '{name}' is read-only in Karma"
    uri = upstream.get("uri") or ""
    parsed = urlparse(uri)
    karma_root = KARMA_URL.rstrip("/") + "/"
    base = urljoin(karma_root, uri)
    # Only a path below KARMA_URL is Karma's proxy; '..', an absolute path, a
    # query or a fragment would send the write somewhere else
    if (
        not uri
        or parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or parsed.path.startswith("/")
        or ".." in parsed.path.split("/")
        or not base.startswith(karma_root)
        or not base[len(karma_root) :].strip("/")
    ):
        return None, (
            f"Karma does not proxy Alertmanager '{name}' (uri: {uri or 'none'}), "
            "so the change cannot be made through it. Use the Karma UI or "
            "Alertmanager directly."
        )
    return base.rstrip("/"), None


def silence_write_failure(response: httpx.Response, action: str) -> str:
    """Explain a failed silence request. Nothing was changed."""
    code = response.status_code
    if code in (401, 403):
        reason = "not permitted (authentication or write access is required)"
    elif code in (404, 405):
        reason = (
            "rejected because the endpoint is not available; Karma's proxy may "
            "be disabled or the silence does not exist"
        )
    else:
        reason = f"failed: {response.text[:200]}"
    return f"Could not {action}: Karma answered {code}, {reason}. Nothing was changed."


@mcp.tool()
async def create_silence(
    cluster: str,
    alertname: str,
    duration: str = "2h",
    comment: str = "Silenced via MCP",
    matchers: str = "",
) -> str:
    """Create a new silence for specific alerts

    The silence is created in the Alertmanager through Karma's proxy. If that
    is not possible (read-only, no proxy, no write access) an error says why
    and nothing is created. Set KARMA_SILENCE_WRITES=off to disable writes.

    Args:
        cluster: Alertmanager name or cluster (e.g., 'eu-prod-1'). Must
            match exactly one Alertmanager.
        alertname: Name of the alert to silence
        duration: Duration of silence ('30m', '2h' or '1d'; at most 7 days)
        comment: Comment explaining why the alert is being silenced
        matchers: Additional exact matchers as 'key=value,key2=value2' (optional)

    Returns:
        The created silence ID, or the reason nothing was created
    """
    if not silence_writes_enabled():
        return SILENCE_WRITES_OFF
    if not alertname.strip():
        return "An alertname is required"

    delta = parse_silence_duration(duration)
    if isinstance(delta, str):
        return delta
    extra_matchers = parse_silence_matchers(matchers)
    if isinstance(extra_matchers, str):
        return extra_matchers

    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                json={},
                headers={"Content-Type": "application/json"},
                timeout=10.0,
            )
            if response.status_code != 200:
                return (
                    f"Error fetching cluster information: code {response.status_code}"
                )

            upstreams = response.json().get("upstreams", {}).get("instances", [])
            upstream, error = find_alertmanager_upstream(upstreams, cluster)
            if error:
                return error
            base, error = alertmanager_write_base(upstream)
            if error:
                return error

            starts_at = datetime.now(UTC)
            ends_at = starts_at + delta
            silence = {
                "matchers": [
                    {
                        "name": "alertname",
                        "value": alertname.strip(),
                        "isRegex": False,
                        "isEqual": True,
                    },
                    *extra_matchers,
                ],
                "startsAt": starts_at.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "endsAt": ends_at.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "createdBy": "karma-mcp",
                "comment": comment,
            }

            try:
                response = await client.post(
                    f"{base}/api/v2/silences",
                    json=silence,
                    headers={"Content-Type": "application/json"},
                    timeout=10.0,
                )
            except httpx.HTTPError as e:
                return (
                    f"No answer from Karma when creating the silence "
                    f"({type(e).__name__}: {e}). It may or may not have been "
                    "created; check with list_silences before retrying."
                )
            if response.status_code not in (200, 201):
                return silence_write_failure(response, "create the silence")

            try:
                silence_id = response.json().get("silenceID")
            except (ValueError, AttributeError):
                silence_id = None
            if not silence_id or not isinstance(silence_id, str):
                return (
                    f"Karma answered {response.status_code} but without a "
                    "silence ID, so it is unclear whether the silence was "
                    "created; check with list_silences or the Karma UI. "
                    f"Answer: {response.text[:200]}"
                )

            return (
                f"✅ Silence created in {upstream.get('name', cluster)}\n\n"
                f"🔕 Alert: {alertname.strip()}\n"
                f"🏷️ Matchers: {len(silence['matchers'])}\n"
                f"⏱️ Until: {ends_at.strftime('%Y-%m-%d %H:%M UTC')} ({duration})\n"
                f"💬 Comment: {comment}\n"
                f"🆔 Silence ID: {silence_id}\n\n"
                "Use delete_silence to expire it early."
            )

    except Exception as e:
        return f"Error creating silence: {str(e)}"


@mcp.tool()
async def delete_silence(silence_id: str, cluster: str) -> str:
    """Delete (expire) an existing silence

    The silence is expired in the Alertmanager through Karma's proxy. If that
    is not possible (read-only, no proxy, no write access) an error says why
    and nothing is changed. Set KARMA_SILENCE_WRITES=off to disable writes.

    Args:
        silence_id: ID of the silence to delete. The first 8 characters, as
            shown by list_silences, are enough if they identify one silence.
        cluster: Alertmanager name or cluster where the silence exists

    Returns:
        Deletion result
    """
    if not silence_writes_enabled():
        return SILENCE_WRITES_OFF
    silence_id = silence_id.strip()
    if len(silence_id) < 8:
        return "silence_id must be at least 8 characters (see list_silences)"

    try:
        async with karma_client() as client:
            response = await client.post(
                f"{KARMA_URL}/alerts.json",
                json={},
                headers={"Content-Type": "application/json"},
                timeout=10.0,
            )
            if response.status_code != 200:
                return (
                    f"Error fetching silence information: code {response.status_code}"
                )

            data = response.json()
            upstreams = data.get("upstreams", {}).get("instances", [])
            upstream, error = find_alertmanager_upstream(upstreams, cluster)
            if error:
                return error
            base, error = alertmanager_write_base(upstream)
            if error:
                return error

            silences = data.get("silences", {}).get(upstream.get("cluster", ""), {})
            if SILENCE_UUID.fullmatch(silence_id):
                # A full ID needs no lookup. Karma's alerts.json can lag a few
                # seconds behind Alertmanager (and may be cached), so a silence
                # created a moment ago may be missing there; Alertmanager
                # answers 404 if it really does not exist.
                full_id = silence_id.lower()
                silence_info = silences.get(full_id, {})
            else:
                candidates = [
                    sid
                    for sid in silences
                    if sid.lower().startswith(silence_id.lower())
                ]
                if not candidates:
                    return (
                        f"Silence ID {silence_id} not found in "
                        f"{upstream.get('name', cluster)}. Karma's data can lag a "
                        "few seconds behind Alertmanager; a full ID is looked up "
                        "directly."
                    )
                if len(candidates) > 1:
                    return (
                        f"Silence ID {silence_id} matches {len(candidates)} "
                        "silences; give more characters of the ID"
                    )
                full_id = candidates[0]
                silence_info = silences[full_id]

            try:
                response = await client.delete(
                    f"{base}/api/v2/silence/{quote(full_id, safe='')}",
                    timeout=10.0,
                )
            except httpx.HTTPError as e:
                return (
                    f"No answer from Karma when expiring silence {full_id} "
                    f"({type(e).__name__}: {e}). It may or may not have been "
                    "expired; check with list_silences."
                )
            if response.status_code not in (200, 204):
                return silence_write_failure(response, "expire the silence")

            return (
                f"✅ Silence expired in {upstream.get('name', cluster)}\n\n"
                f"🆔 Silence ID: {full_id}\n"
                f"💬 Original comment: {silence_info.get('comment', 'N/A')}\n"
                f"👤 Created by: {silence_info.get('createdBy', 'unknown')}"
            )

    except Exception as e:
        return f"Error deleting silence: {str(e)}"


if __name__ == "__main__":
    logger.info(f"Starting MCP server for Karma at {KARMA_URL}")
    mcp.run()
