"""
Unit tests for MCP tools
"""

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from karma_mcp.server import (
    alertmanager_write_base,
    apply_label_filter,
    check_karma,
    create_silence,
    delete_silence,
    extract_alert_metadata,
    filter_alerts_by_label,
    find_alertmanager_upstream,
    get_alert_details,
    get_alert_details_multi_cluster,
    get_alerts_by_state,
    get_alerts_summary,
    labels_list_to_dict,
    list_active_alerts,
    list_alerts,
    list_alerts_by_cluster,
    list_clusters,
    list_silences,
    list_suppressed_alerts,
    parse_silence_duration,
    parse_silence_matchers,
    resolve_severity,
    search_alerts_by_container,
)
from karma_mcp.server import (
    list_alerts_by_label as list_alerts_by_label_tool,
)


class TestSeverityExtraction:
    """Test suite for severity label extraction from both group and alert labels"""

    def test_labels_list_to_dict(self):
        """Test converting label list to dict"""
        labels = [
            {"name": "severity", "value": "critical"},
            {"name": "namespace", "value": "default"},
        ]
        result = labels_list_to_dict(labels)
        assert result == {"severity": "critical", "namespace": "default"}

    def test_labels_list_to_dict_empty(self):
        """Test converting empty label list"""
        assert labels_list_to_dict([]) == {}
        assert labels_list_to_dict(None) == {}

    def test_resolve_severity_from_group_labels(self):
        """Test severity found in group labels"""
        group = {"severity": "critical"}
        alert = {"namespace": "default"}
        assert resolve_severity(group, alert) == "critical"

    def test_resolve_severity_from_alert_labels(self):
        """Test severity found only in alert labels (not in group)"""
        group = {"alertname": "KubePodCrashLooping"}
        alert = {"severity": "critical", "namespace": "default"}
        assert resolve_severity(group, alert) == "critical"

    def test_resolve_severity_missing_from_both(self):
        """Test severity missing from both group and alert labels"""
        group = {"alertname": "TestAlert"}
        alert = {"namespace": "default"}
        assert resolve_severity(group, alert) == "none"

    def test_resolve_severity_group_takes_precedence(self):
        """Test group severity takes precedence over alert severity"""
        group = {"severity": "warning"}
        alert = {"severity": "critical"}
        assert resolve_severity(group, alert) == "warning"

    def test_extract_alert_metadata_severity_at_group_level(self):
        """Test metadata extraction when severity is at group level"""
        group = {
            "labels": [
                {"name": "alertname", "value": "KubePodCrashLooping"},
                {"name": "severity", "value": "critical"},
            ],
        }
        alert = {
            "labels": [
                {"name": "namespace", "value": "production"},
            ],
            "state": "active",
            "alertmanager": [{"cluster": "prod", "name": "am1"}],
        }
        metadata = extract_alert_metadata(group, alert)
        assert metadata["severity"] == "critical"

    def test_extract_alert_metadata_severity_at_alert_level(self):
        """Test metadata extraction when severity is only at alert level"""
        group = {
            "labels": [
                {"name": "alertname", "value": "KubePodCrashLooping"},
            ],
        }
        alert = {
            "labels": [
                {"name": "severity", "value": "critical"},
                {"name": "namespace", "value": "argocd-edge"},
            ],
            "state": "active",
            "alertmanager": [{"cluster": "infratest-dev", "name": "am1"}],
        }
        metadata = extract_alert_metadata(group, alert)
        assert metadata["severity"] == "critical"
        assert metadata["namespace"] == "argocd-edge"
        assert metadata["cluster"] == "infratest-dev"

    def test_extract_alert_metadata_severity_in_shared_labels(self):
        """Test metadata extraction when severity is in shared labels (Karma dedup)"""
        group = {
            "labels": [
                {"name": "alertname", "value": "KubeJobNotCompleted"},
            ],
            "shared": {
                "labels": [
                    {"name": "severity", "value": "warning"},
                    {"name": "namespace", "value": "argocd-edge"},
                ],
                "annotations": [],
                "silences": {},
                "sources": [],
                "clusters": ["internal-sta"],
            },
        }
        alert = {
            "labels": [
                {"name": "instance", "value": "10.74.91.2:8080"},
            ],
            "state": "active",
            "alertmanager": [{"cluster": "internal-sta", "name": "am1"}],
        }
        metadata = extract_alert_metadata(group, alert)
        assert metadata["severity"] == "warning"
        assert metadata["namespace"] == "argocd-edge"
        assert metadata["cluster"] == "internal-sta"

    def test_resolve_severity_shared_labels(self):
        """Test resolve_severity checks shared labels"""
        group = {"alertname": "TestAlert"}
        alert = {"namespace": "default"}
        shared = {"severity": "critical"}
        assert resolve_severity(group, alert, shared) == "critical"

    def test_resolve_severity_group_over_shared(self):
        """Test group labels take precedence over shared labels"""
        group = {"severity": "warning"}
        alert = {}
        shared = {"severity": "critical"}
        assert resolve_severity(group, alert, shared) == "warning"

    @pytest.mark.asyncio
    async def test_list_active_alerts_severity_at_alert_level(self, env_setup):
        """Test list_active_alerts correctly shows severity from alert labels"""
        from tests.fixtures.karma_data import SAMPLE_KARMA_RESPONSE_SEVERITY_ON_ALERT

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = SAMPLE_KARMA_RESPONSE_SEVERITY_ON_ALERT
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_active_alerts()

            assert "KubePodCrashLooping" in result
            assert "critical" in result.lower()
            # Must NOT show "unknown" or "none" for severity
            assert "Severity: unknown" not in result
            assert "Severity: none" not in result

    @pytest.mark.asyncio
    async def test_list_alerts_by_cluster_severity_at_alert_level(self, env_setup):
        """Test list_alerts_by_cluster correctly shows severity from alert labels"""
        from tests.fixtures.karma_data import SAMPLE_KARMA_RESPONSE_SEVERITY_ON_ALERT

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = SAMPLE_KARMA_RESPONSE_SEVERITY_ON_ALERT
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_cluster("infratest-dev")

            assert "KubePodCrashLooping" in result
            assert "critical" in result.lower()
            assert "Severity: none" not in result


class TestCheckKarma:
    """Test suite for check_karma function"""

    @pytest.mark.asyncio
    async def test_check_karma_success(self, env_setup, health_response):
        """Test successful karma health check"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_client.get.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await check_karma()

            assert "✓ Karma is running" in result
            assert env_setup in result
            mock_client.get.assert_called_once_with(f"{env_setup}/health")

    @pytest.mark.asyncio
    async def test_check_karma_http_error(self, env_setup):
        """Test karma health check with HTTP error"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 500
            mock_client.get.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await check_karma()

            assert "⚠ Karma responded with code 500" in result

    @pytest.mark.asyncio
    async def test_check_karma_connection_error(self, env_setup):
        """Test karma health check with connection error"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_client.get.side_effect = Exception("Connection refused")
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await check_karma()

            assert "✗ Error connecting to Karma" in result
            assert "Connection refused" in result


class TestListAlerts:
    """Test suite for list_alerts function"""

    @pytest.mark.asyncio
    async def test_list_alerts_success(self, env_setup, sample_karma_data):
        """Test successful alert listing"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts()

            assert "Found 3 alerts" in result
            assert "KubePodCrashLooping" in result
            assert "HighMemoryUsage" in result
            mock_client.post.assert_called_once()

    @pytest.mark.asyncio
    async def test_list_alerts_empty_response(self, env_setup, empty_karma_data):
        """Test alert listing with empty response"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = empty_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts()

            assert "No active alerts" in result

    @pytest.mark.asyncio
    async def test_list_alerts_http_error(self, env_setup):
        """Test alert listing with HTTP error"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 500
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts()

            assert "Error fetching alerts: code 500" in result

    @pytest.mark.asyncio
    async def test_list_alerts_flags_truncated_groups(self, env_setup):
        """A group with more than 10 alerts says how many were left out"""
        alerts = [
            {
                "state": "active",
                "labels": [{"name": "instance", "value": f"node-{i}"}],
                "alertmanager": [{"name": "am", "cluster": "c"}],
            }
            for i in range(13)
        ]
        data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [
                                {"name": "alertname", "value": "DiskFull"},
                                {"name": "severity", "value": "warning"},
                            ],
                            "alerts": alerts,
                        }
                    ]
                }
            ]
        }
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts()

            assert "Found 13 alerts" in result
            assert result.count("• DiskFull") == 10
            assert "... and 3 more DiskFull alerts" in result


class TestGetAlertsSummary:
    """Test suite for get_alerts_summary function"""

    @pytest.mark.asyncio
    async def test_get_alerts_summary_success(self, env_setup, sample_karma_data):
        """Test successful alerts summary"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alerts_summary()

            assert "Total Alerts: 3" in result
            assert "Active: 2" in result
            assert "Suppressed: 1" in result
            assert "By Severity:" in result


class TestStateFiltering:
    """Test suite for state filtering functions"""

    @pytest.mark.asyncio
    async def test_list_active_alerts(self, env_setup, sample_karma_data):
        """Test listing only active alerts"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_active_alerts()

            assert "Active Alerts (Non-Suppressed)" in result
            assert "Total Active Alerts: 2" in result
            # Should contain KubePodCrashLooping active instance and HighMemoryUsage
            assert "🔥" in result  # Fire emoji for active alerts
            assert "teddy-prod / production: 10.1.1.1:8080" in result
            assert "not fetched" not in result

    @pytest.mark.asyncio
    async def test_list_active_alerts_cluster_shared_labels_and_truncation(
        self, env_setup
    ):
        """Shows cluster, reads namespace from shared labels, flags truncated groups"""
        data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [
                                {"name": "alertname", "value": "KubeJobFailed"},
                                {"name": "severity", "value": "warning"},
                            ],
                            "shared": {
                                "labels": [
                                    {"name": "namespace", "value": "crossplane-system"}
                                ]
                            },
                            "alerts": [
                                {
                                    "labels": [
                                        {"name": "instance", "value": "10.0.0.1:8080"}
                                    ],
                                    "state": "active",
                                    "alertmanager": [{"cluster": "internal-sta"}],
                                }
                            ],
                            "totalAlerts": 4,
                        }
                    ]
                }
            ]
        }
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_active_alerts(group_limit=1)

            assert "internal-sta / crossplane-system: 10.0.0.1:8080" in result
            assert "3 more not fetched (group_limit=1)" in result
            assert "3 alerts (any state) were not fetched" in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("with_active_group", [False, True])
    async def test_list_active_alerts_reports_omitted_without_active_instance(
        self, env_setup, with_active_group
    ):
        """Omitted alerts are reported even when their group returned only suppressed"""
        suppressed_group = {
            "labels": [{"name": "alertname", "value": "TargetDown"}],
            "alerts": [
                {"state": "suppressed", "alertmanager": [{"cluster": "mtn-prod"}]}
            ],
            "totalAlerts": 5,
        }
        active_group = {
            "labels": [{"name": "alertname", "value": "KubePodNotReady"}],
            "alerts": [
                {
                    "labels": [{"name": "namespace", "value": "default"}],
                    "state": "active",
                    "alertmanager": [{"cluster": "teddy-prod"}],
                }
            ],
            "totalAlerts": 1,
        }
        groups = [suppressed_group] + ([active_group] if with_active_group else [])
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = {"grids": [{"alertGroups": groups}]}
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_active_alerts(group_limit=1)

            assert "4 alerts (any state) were not fetched" in result
            assert "TargetDown: 4 not fetched" in result
            if with_active_group:
                assert "teddy-prod / default" in result
            else:
                assert result.startswith("No active alerts found.")

    @pytest.mark.asyncio
    async def test_list_suppressed_alerts(self, env_setup, sample_karma_data):
        """Test listing only suppressed alerts"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_suppressed_alerts()

            assert "Suppressed Alerts" in result
            assert "Total Suppressed Alerts: 1" in result
            assert "🔕" in result  # Muted emoji for suppressed alerts

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "state,expected_function",
        [
            ("active", "list_active_alerts"),
            ("suppressed", "list_suppressed_alerts"),
            ("all", "list_alerts"),
        ],
    )
    async def test_get_alerts_by_state_valid_states(
        self, state, expected_function, env_setup, sample_karma_data
    ):
        """Test get_alerts_by_state with valid states"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alerts_by_state(state)

            # Verify result contains expected content based on state
            if state == "active":
                assert "Active Alerts" in result
            elif state == "suppressed":
                assert "Suppressed Alerts" in result
            else:  # all
                assert "Found" in result and "alerts" in result

    @pytest.mark.asyncio
    async def test_get_alerts_by_state_invalid_state(self):
        """Test get_alerts_by_state with invalid state"""
        result = await get_alerts_by_state("invalid")

        assert "Invalid state 'invalid'" in result
        assert "Valid options: active, suppressed, all" in result

    @pytest.mark.asyncio
    async def test_list_active_alerts_no_active_alerts(self, env_setup):
        """Test list_active_alerts when no active alerts exist"""
        # Create data with only suppressed alerts
        suppressed_only_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [{"name": "alertname", "value": "TestAlert"}],
                            "alerts": [
                                {
                                    "state": "suppressed",
                                    "labels": [{"name": "namespace", "value": "test"}],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = suppressed_only_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_active_alerts()

            assert "No active alerts found" in result

    @pytest.mark.asyncio
    async def test_list_suppressed_alerts_no_suppressed_alerts(self, env_setup):
        """Test list_suppressed_alerts when no suppressed alerts exist"""
        # Create data with only active alerts
        active_only_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [{"name": "alertname", "value": "TestAlert"}],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [{"name": "namespace", "value": "test"}],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = active_only_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_suppressed_alerts()

            assert "No suppressed alerts found" in result


class TestGetAlertDetails:
    """Test suite for get_alert_details function"""

    @pytest.mark.asyncio
    async def test_get_alert_details_success(self, env_setup, sample_karma_data):
        """Test successful alert details retrieval"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alert_details("KubePodCrashLooping")

            assert "Found 2 instance(s) of KubePodCrashLooping" in result
            assert "Instance 1:" in result
            assert "Instance 2:" in result
            assert "State:" in result
            assert "Namespace:" in result

    @pytest.mark.asyncio
    async def test_get_alert_details_not_found(self, env_setup, sample_karma_data):
        """Test alert details for non-existent alert"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alert_details("NonExistentAlert")

            assert "No alert found with name: NonExistentAlert" in result


class TestListClusters:
    """Test suite for list_clusters function"""

    @pytest.mark.asyncio
    async def test_list_clusters_success(self, env_setup, sample_karma_data):
        """Test successful cluster listing"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_clusters()

            assert "Available Kubernetes Clusters" in result
            assert "teddy-prod" in result
            assert "Total Clusters:" in result

    @pytest.mark.asyncio
    async def test_list_clusters_counts_alert_once_per_ha_cluster(self, env_setup):
        """An alert reported by every member of an HA cluster counts once"""
        members = [{"name": f"am-{i}", "cluster": "ha"} for i in range(3)]
        data = {
            "upstreams": {
                "instances": [
                    {"name": "am-0", "cluster": "ha", "version": "0.27.0"},
                    {"name": "solo", "cluster": "single", "version": "0.27.0"},
                ]
            },
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": {"alertname": "HighLatency"},
                            "alerts": [
                                # reported by all three HA members
                                {"alertmanager": members},
                                # reported by a single-member cluster
                                {
                                    "alertmanager": [
                                        {"name": "solo", "cluster": "single"}
                                    ]
                                },
                            ],
                        }
                    ]
                }
            ],
        }
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_clusters()

            ha_section = result.split("ha\n")[1].split("\n\n")[0]
            assert "Active Alerts: 1" in ha_section
            assert "Active Alerts: 3" not in result
            assert "Total Alert Instances: 2" in result


class TestListAlertsByCluster:
    """Test suite for list_alerts_by_cluster function"""

    @pytest.mark.asyncio
    async def test_list_alerts_by_cluster_success(self, env_setup, sample_karma_data):
        """Test successful alert filtering by cluster"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_cluster("teddy-prod")

            assert "Alerts in cluster 'teddy-prod'" in result
            # Should contain alerts from the sample data
            assert "KubePodCrashLooping" in result or "HighMemoryUsage" in result

    @pytest.mark.asyncio
    async def test_list_alerts_by_cluster_not_found(self, env_setup, sample_karma_data):
        """Test alert filtering by non-existent cluster"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = sample_karma_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_cluster("non-existent-cluster")

            assert "No alerts found for cluster: non-existent-cluster" in result


class TestFilterAlertsByLabel:
    """Test suite for filter_alerts_by_label helper"""

    def test_filter_matches_group_label(self, sample_karma_data):
        """Group-level label matches every alert in the group"""
        # SAMPLE_KARMA_RESPONSE has exactly one group with severity=critical
        # at the group level (KubePodCrashLooping with two alerts)
        result = filter_alerts_by_label(sample_karma_data, "severity", "critical")
        groups = [g for grid in result["grids"] for g in grid["alertGroups"]]
        assert len(groups) == 1
        group_labels = labels_list_to_dict(groups[0].get("labels", []))
        assert group_labels.get("severity") == "critical"
        alert_ids = sorted(a["id"] for a in groups[0]["alerts"])
        assert alert_ids == ["alert-1", "alert-2"]

    def test_filter_matches_alert_label(self):
        """Alert-level label matches only that specific alert"""
        from tests.fixtures.karma_data import SAMPLE_KARMA_RESPONSE_WITH_TEAMS

        result = filter_alerts_by_label(
            SAMPLE_KARMA_RESPONSE_WITH_TEAMS, "team", "watson"
        )
        alerts = [
            a
            for grid in result["grids"]
            for g in grid["alertGroups"]
            for a in g["alerts"]
        ]
        assert len(alerts) == 1
        assert alerts[0]["id"] == "alert-team-3"

    def test_filter_is_case_insensitive(self):
        """Label value comparison ignores case"""
        from tests.fixtures.karma_data import SAMPLE_KARMA_RESPONSE_WITH_TEAMS

        result = filter_alerts_by_label(
            SAMPLE_KARMA_RESPONSE_WITH_TEAMS, "team", "SHERLOCKS"
        )
        alerts = [
            a
            for grid in result["grids"]
            for g in grid["alertGroups"]
            for a in g["alerts"]
        ]
        # Group-level "sherlocks" + alert-level "Sherlocks"
        assert len(alerts) == 2

    def test_filter_no_match_returns_empty_grids(self):
        """Unknown label value yields empty grids"""
        from tests.fixtures.karma_data import SAMPLE_KARMA_RESPONSE_WITH_TEAMS

        result = filter_alerts_by_label(
            SAMPLE_KARMA_RESPONSE_WITH_TEAMS, "team", "no-such-team"
        )
        assert result["grids"] == []

    def test_filter_label_name_is_case_insensitive(self):
        """Label *name* lookup must ignore case so 'Team' matches 'team'."""
        from tests.fixtures.karma_data import SAMPLE_KARMA_RESPONSE_WITH_TEAMS

        result = filter_alerts_by_label(
            SAMPLE_KARMA_RESPONSE_WITH_TEAMS, "Team", "platform"
        )
        alert_ids = sorted(
            a["id"]
            for grid in result["grids"]
            for g in grid["alertGroups"]
            for a in g["alerts"]
        )
        # platform team has two alerts: PlatformOnEdge, PlatformOnTeddy
        assert alert_ids == ["alert-team-5", "alert-team-6"]

    def test_filter_matches_shared_label(self, karma_data_severity_shared):
        """Labels deduplicated into group.shared.labels must still match.

        Karma hoists labels common to every alert in a group (severity is
        the canonical example) into group.shared.labels. Without checking
        that location, list_alerts_by_label("severity", "critical") would
        silently miss the most common case.
        """
        result = filter_alerts_by_label(
            karma_data_severity_shared, "severity", "critical"
        )
        alerts = [
            a
            for grid in result["grids"]
            for g in grid["alertGroups"]
            for a in g["alerts"]
        ]
        assert len(alerts) == 1
        assert alerts[0]["id"] == "alert-4"


class TestListAlertsByLabel:
    """Test suite for list_alerts_by_label MCP tool"""

    @pytest.mark.asyncio
    async def test_matches_group_and_alert_labels(
        self, env_setup, karma_data_with_teams
    ):
        """Label filter surfaces both group-level and alert-level matches"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = karma_data_with_teams
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_label_tool("team", "sherlocks")

            assert "team='sherlocks'" in result
            assert "SherlocksHighLatency" in result
            assert "PerAlertTeamLabel" in result
            # Watson alert and the team-less alert must not leak in
            assert "NoTeamAlert" not in result
            assert "10.1.1.3:8080" not in result

    @pytest.mark.asyncio
    async def test_no_match_returns_empty_message(
        self, env_setup, karma_data_with_teams
    ):
        """Unknown value yields a friendly empty message"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = karma_data_with_teams
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_label_tool("team", "ghost-team")

            assert "No alerts found for team=ghost-team" in result

    @pytest.mark.asyncio
    async def test_works_for_arbitrary_label_keys(
        self, env_setup, karma_data_with_teams
    ):
        """Filter is generic — any label key, not just 'team'."""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = karma_data_with_teams
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            # 'severity' is a regular label, no team semantics involved
            result = await list_alerts_by_label_tool("severity", "critical")

            assert "severity='critical'" in result
            assert "SherlocksHighLatency" in result

    @pytest.mark.asyncio
    async def test_cluster_filter_scopes_to_single_cluster(
        self, env_setup, karma_data_with_teams
    ):
        """cluster_filter narrows the label match to one cluster"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = karma_data_with_teams
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_label_tool(
                "team", "platform", cluster_filter="edge-prod"
            )

            assert "in cluster 'edge-prod'" in result
            assert "PlatformOnEdge" in result
            # Must not include the platform alert in the other cluster
            assert "PlatformOnTeddy" not in result

    @pytest.mark.asyncio
    async def test_cluster_filter_no_match(self, env_setup, karma_data_with_teams):
        """Empty result when label exists but not in the requested cluster"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = karma_data_with_teams
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_label_tool(
                "team", "platform", cluster_filter="non-existent-cluster"
            )

            assert (
                "No alerts found for team=platform in cluster 'non-existent-cluster'"
                in result
            )

    @pytest.mark.asyncio
    async def test_matches_label_deduplicated_into_shared(
        self, env_setup, karma_data_severity_shared
    ):
        """End-to-end: severity hoisted into group.shared.labels still matches."""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = karma_data_severity_shared
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts_by_label_tool("severity", "critical")

            assert "severity='critical'" in result
            assert "KubePodCrashLooping" in result
            assert "No alerts found" not in result


class TestErrorHandling:
    """Test suite for error handling scenarios"""

    @pytest.mark.asyncio
    async def test_connection_timeout(self, env_setup):
        """Test behavior when connection times out"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_client.post.side_effect = httpx.TimeoutException("Request timeout")
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts()

            assert "Error connecting to Karma" in result
            assert "Request timeout" in result

    @pytest.mark.asyncio
    async def test_invalid_json_response(self, env_setup):
        """Test behavior when Karma returns invalid JSON"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.side_effect = ValueError("Invalid JSON")
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await list_alerts()

            assert "Error connecting to Karma" in result
            assert "Invalid JSON" in result


class TestSearchAlertsByContainer:
    """Test suite for search_alerts_by_container function"""

    @pytest.mark.asyncio
    async def test_search_container_success(self, env_setup):
        """Test successful container search across clusters"""
        # Create test data with container labels
        container_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [
                                {"name": "alertname", "value": "KubePodCrashLooping"},
                                {"name": "severity", "value": "critical"},
                            ],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [
                                        {
                                            "name": "container",
                                            "value": "nginx-container",
                                        },
                                        {"name": "namespace", "value": "default"},
                                        {"name": "pod", "value": "nginx-pod-123"},
                                    ],
                                    "alertmanager": [
                                        {"cluster": "prod-cluster", "name": "am1"}
                                    ],
                                    "startsAt": "2024-01-01T10:00:00Z",
                                },
                                {
                                    "state": "suppressed",
                                    "labels": [
                                        {
                                            "name": "container",
                                            "value": "nginx-container",
                                        },
                                        {"name": "namespace", "value": "staging"},
                                        {"name": "pod", "value": "nginx-pod-456"},
                                    ],
                                    "alertmanager": [
                                        {"cluster": "staging-cluster", "name": "am2"}
                                    ],
                                    "startsAt": "2024-01-01T11:00:00Z",
                                },
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = container_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await search_alerts_by_container("nginx")

            assert "Container Alert Search: 'nginx'" in result
            assert "prod-cluster" in result
            assert "staging-cluster" in result
            assert "nginx-container" in result
            assert "Total: 2 alert instances" in result
            assert "across 2 clusters" in result

    @pytest.mark.asyncio
    async def test_search_container_with_cluster_filter(self, env_setup):
        """Test container search with cluster filter"""
        container_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [
                                {"name": "alertname", "value": "ContainerAlert"},
                                {"name": "severity", "value": "warning"},
                            ],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [
                                        {"name": "container", "value": "my-container"},
                                        {"name": "namespace", "value": "prod"},
                                    ],
                                    "alertmanager": [
                                        {"cluster": "prod-cluster", "name": "am1"}
                                    ],
                                },
                                {
                                    "state": "active",
                                    "labels": [
                                        {"name": "container", "value": "my-container"},
                                        {"name": "namespace", "value": "staging"},
                                    ],
                                    "alertmanager": [
                                        {"cluster": "staging-cluster", "name": "am2"}
                                    ],
                                },
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = container_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await search_alerts_by_container("my-container", "prod-cluster")

            assert "in cluster 'prod-cluster'" in result
            assert "prod-cluster" in result
            assert "staging-cluster" not in result
            assert "Total: 1 alert instance" in result
            assert "across 1 cluster" in result

    @pytest.mark.asyncio
    async def test_search_container_not_found(self, env_setup):
        """Test container search when no matching containers found"""
        empty_data = {"grids": [{"alertGroups": []}]}

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = empty_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await search_alerts_by_container("nonexistent-container")

            assert "No alerts found for container 'nonexistent-container'" in result
            assert "across all clusters" in result

    @pytest.mark.asyncio
    async def test_search_container_no_cluster_match(self, env_setup):
        """Test container search when no matching clusters found"""
        container_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [{"name": "alertname", "value": "TestAlert"}],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [
                                        {"name": "container", "value": "my-container"}
                                    ],
                                    "alertmanager": [
                                        {"cluster": "other-cluster", "name": "am1"}
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = container_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await search_alerts_by_container(
                "my-container", "nonexistent-cluster"
            )

            assert "No alerts found for container 'my-container'" in result
            assert "in cluster 'nonexistent-cluster'" in result

    @pytest.mark.asyncio
    async def test_search_container_http_error(self, env_setup):
        """Test container search with HTTP error"""
        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 500
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await search_alerts_by_container("my-container")

            assert "Error fetching alerts: code 500" in result

    @pytest.mark.asyncio
    async def test_search_container_case_insensitive(self, env_setup):
        """Test that container search is case insensitive"""
        container_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [{"name": "alertname", "value": "TestAlert"}],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [
                                        {
                                            "name": "container",
                                            "value": "NGINX-Container",
                                        },
                                        {"name": "namespace", "value": "default"},
                                    ],
                                    "alertmanager": [
                                        {"cluster": "test-cluster", "name": "am1"}
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = container_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await search_alerts_by_container("nginx")

            assert "NGINX-Container" in result
            assert "Total: 1 alert instance" in result


class TestGetAlertDetailsMultiCluster:
    """Test suite for get_alert_details_multi_cluster function"""

    @pytest.mark.asyncio
    async def test_alert_details_multi_cluster_success(self, env_setup):
        """Test successful multi-cluster alert details retrieval"""
        # Create test data with alerts across multiple clusters
        multi_cluster_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [
                                {"name": "alertname", "value": "KubePodCrashLooping"},
                                {"name": "severity", "value": "critical"},
                            ],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [
                                        {"name": "namespace", "value": "default"},
                                        {"name": "pod", "value": "app-pod-123"},
                                        {"name": "container", "value": "app-container"},
                                    ],
                                    "annotations": [
                                        {
                                            "name": "description",
                                            "value": "Pod is crash looping",
                                        },
                                        {
                                            "name": "summary",
                                            "value": "Pod crash loop detected",
                                        },
                                    ],
                                    "alertmanager": [
                                        {"cluster": "prod-cluster", "name": "am1"}
                                    ],
                                    "startsAt": "2024-01-01T10:00:00Z",
                                },
                                {
                                    "state": "active",
                                    "labels": [
                                        {"name": "namespace", "value": "staging"},
                                        {"name": "pod", "value": "app-pod-456"},
                                    ],
                                    "annotations": [
                                        {
                                            "name": "description",
                                            "value": "Pod is crash looping in staging",
                                        }
                                    ],
                                    "alertmanager": [
                                        {"cluster": "staging-cluster", "name": "am2"}
                                    ],
                                    "startsAt": "2024-01-01T11:00:00Z",
                                },
                                {
                                    "state": "suppressed",
                                    "labels": [
                                        {"name": "namespace", "value": "dev"},
                                        {"name": "pod", "value": "app-pod-789"},
                                    ],
                                    "alertmanager": [
                                        {"cluster": "dev-cluster", "name": "am3"}
                                    ],
                                    "startsAt": "2024-01-01T12:00:00Z",
                                },
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = multi_cluster_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alert_details_multi_cluster("KubePodCrashLooping")

            assert "Alert Details: 'KubePodCrashLooping'" in result
            assert "Total Instances: 3" in result
            assert "Clusters Affected: 3" in result
            assert "prod-cluster" in result
            assert "staging-cluster" in result
            assert "dev-cluster" in result
            assert "2 active, 1 suppressed" in result
            assert "Severity: critical" in result

    @pytest.mark.asyncio
    async def test_alert_details_multi_cluster_with_filter(self, env_setup):
        """Test multi-cluster alert details with cluster filter"""
        multi_cluster_data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [
                                {"name": "alertname", "value": "HighMemoryUsage"},
                                {"name": "severity", "value": "warning"},
                            ],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [{"name": "namespace", "value": "prod"}],
                                    "alertmanager": [
                                        {"cluster": "prod-cluster", "name": "am1"}
                                    ],
                                },
                                {
                                    "state": "active",
                                    "labels": [
                                        {"name": "namespace", "value": "staging"}
                                    ],
                                    "alertmanager": [
                                        {"cluster": "staging-cluster", "name": "am2"}
                                    ],
                                },
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = multi_cluster_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alert_details_multi_cluster(
                "HighMemoryUsage", "prod-cluster"
            )

            assert "in cluster 'prod-cluster'" in result
            assert "prod-cluster" in result
            assert "staging-cluster" not in result
            assert "Total: 1 instance" in result

    @pytest.mark.asyncio
    async def test_alert_details_multi_cluster_not_found(self, env_setup):
        """Test multi-cluster alert details when alert not found"""
        empty_data = {"grids": [{"alertGroups": []}]}

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = empty_data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alert_details_multi_cluster("NonExistentAlert")

            assert "No instances of alert 'NonExistentAlert' found" in result
            assert "across all clusters" in result

    @pytest.mark.asyncio
    async def test_alert_details_case_insensitive(self, env_setup):
        """Test that alert name search is case insensitive"""
        data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [
                                {"name": "alertname", "value": "KubePodCrashLooping"}
                            ],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [],
                                    "alertmanager": [
                                        {"cluster": "test-cluster", "name": "am1"}
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            # Search with lowercase name
            result = await get_alert_details_multi_cluster("kubepodcrashlooping")

            assert "Alert Details: 'kubepodcrashlooping'" in result
            assert "Total Instances: 1" in result

    @pytest.mark.asyncio
    async def test_alert_details_with_annotations(self, env_setup):
        """Test that alert annotations are properly displayed"""
        data = {
            "grids": [
                {
                    "alertGroups": [
                        {
                            "labels": [{"name": "alertname", "value": "TestAlert"}],
                            "alerts": [
                                {
                                    "state": "active",
                                    "labels": [
                                        {"name": "service", "value": "api-service"},
                                        {
                                            "name": "deployment",
                                            "value": "api-deployment",
                                        },
                                    ],
                                    "annotations": [
                                        {
                                            "name": "description",
                                            "value": "This is a test description that is quite long and should be truncated if it exceeds the maximum length that we have defined for descriptions in the output formatting logic",
                                        },
                                        {
                                            "name": "summary",
                                            "value": "Test alert summary",
                                        },
                                    ],
                                    "alertmanager": [
                                        {"cluster": "test-cluster", "name": "am1"}
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

        with patch("karma_mcp.server.karma_client") as mock_client_class:
            mock_client = AsyncMock()
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = data
            mock_client.post.return_value = mock_response
            mock_client_class.return_value.__aenter__.return_value = mock_client

            result = await get_alert_details_multi_cluster("TestAlert")

            assert "Summary: Test alert summary" in result
            assert "Description:" in result
            assert "..." in result  # Description should be truncated
            assert "service=api-service" in result
            assert "deployment=api-deployment" in result


def _alert(instance: str, state: str = "active", cluster: str = "c1") -> dict:
    return {
        "annotations": [],
        "labels": [{"name": "instance", "value": instance}],
        "startsAt": "2025-09-04T09:30:00Z",
        "state": state,
        "alertmanager": [{"cluster": cluster, "name": "am", "state": state}],
        "receiver": "web.hook",
        "id": f"id-{instance}",
    }


def _group(alertname: str, team: str, alerts: list) -> dict:
    return {
        "receiver": "web.hook",
        "labels": [
            {"name": "alertname", "value": alertname},
            {"name": "severity", "value": "warning"},
            {"name": "team", "value": team},
        ],
        "alerts": alerts,
        "id": f"group-{alertname}",
        "totalAlerts": len(alerts),
    }


@pytest.fixture
def two_team_data():
    """Alerts owned by two teams, one of them suppressed."""
    return {
        "status": "success",
        "upstreams": {
            "instances": [
                {"name": "am", "cluster": "c1", "version": "0.27.0", "error": ""}
            ]
        },
        "grids": [
            {
                "labelName": "",
                "labelValue": "",
                "alertGroups": [
                    _group(
                        "PlatformDiskFull",
                        "platform",
                        [_alert("10.0.0.1"), _alert("10.0.0.2", "suppressed")],
                    ),
                    _group("OtherQueueLag", "other", [_alert("10.0.0.9")]),
                ],
            }
        ],
    }


def _mock_karma(data):
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = data
    mock_client.post.return_value = mock_response
    mock_client_class = patch("karma_mcp.server.karma_client")
    return mock_client_class, mock_client


class TestLabelFilterOnAlertTools:
    """label_name/label_value narrows the state, summary and detail tools."""

    @pytest.mark.parametrize(
        ("tool", "expected", "absent"),
        [
            (list_alerts, "PlatformDiskFull", "OtherQueueLag"),
            (list_active_alerts, "PlatformDiskFull", "OtherQueueLag"),
            (list_suppressed_alerts, "PlatformDiskFull", "OtherQueueLag"),
        ],
    )
    @pytest.mark.asyncio
    async def test_listing_tools_filter_by_team(
        self, env_setup, two_team_data, tool, expected, absent
    ):
        patcher, mock_client = _mock_karma(two_team_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await tool(label_name="team", label_value="platform")

        assert expected in result
        assert absent not in result

    @pytest.mark.asyncio
    async def test_without_label_nothing_is_filtered(self, env_setup, two_team_data):
        patcher, mock_client = _mock_karma(two_team_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_active_alerts()

        assert "PlatformDiskFull" in result
        assert "OtherQueueLag" in result

    @pytest.mark.asyncio
    async def test_active_and_suppressed_stay_separate_within_a_team(
        self, env_setup, two_team_data
    ):
        patcher, mock_client = _mock_karma(two_team_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            active = await get_alerts_by_state(
                "active", label_name="team", label_value="platform"
            )
            suppressed = await get_alerts_by_state(
                "suppressed", label_name="team", label_value="platform"
            )

        assert "10.0.0.1" in active
        assert "10.0.0.2" not in active
        assert "10.0.0.2" in suppressed
        assert "10.0.0.1" not in suppressed

    @pytest.mark.asyncio
    async def test_state_all_passes_the_label_through(self, env_setup, two_team_data):
        patcher, mock_client = _mock_karma(two_team_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await get_alerts_by_state(
                "all", label_name="team", label_value="other"
            )

        assert "OtherQueueLag" in result
        assert "PlatformDiskFull" not in result

    @pytest.mark.asyncio
    async def test_summary_counts_only_the_team(self, env_setup, two_team_data):
        patcher, mock_client = _mock_karma(two_team_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await get_alerts_summary(label_name="team", label_value="platform")

        assert "Total Alerts: 2" in result
        assert "OtherQueueLag" not in result

    @pytest.mark.asyncio
    async def test_alert_details_only_returns_the_team_instances(
        self, env_setup, two_team_data
    ):
        # The same alertname owned by two teams: only the requested team's
        # instances come back.
        two_team_data["grids"][0]["alertGroups"].append(
            _group("PlatformDiskFull", "other", [_alert("10.9.9.9")])
        )
        patcher, mock_client = _mock_karma(two_team_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            details = await get_alert_details(
                "PlatformDiskFull", label_name="team", label_value="platform"
            )
            multi = await get_alert_details_multi_cluster(
                "PlatformDiskFull", label_name="team", label_value="platform"
            )

        for result in (details, multi):
            assert "10.0.0.1" in result
            assert "10.9.9.9" not in result

    @pytest.mark.parametrize(
        "tool",
        [
            list_alerts,
            get_alerts_summary,
            list_active_alerts,
            list_suppressed_alerts,
            list_silences,
        ],
    )
    @pytest.mark.parametrize(
        "kwargs",
        [{"label_name": "team"}, {"label_value": "platform"}],
    )
    @pytest.mark.asyncio
    async def test_half_a_label_filter_is_rejected(
        self, env_setup, two_team_data, tool, kwargs
    ):
        # Must not silently ignore the filter and return every team's data.
        patcher, mock_client = _mock_karma(two_team_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await tool(**kwargs)

        assert "label_name and label_value must be given together" in result
        mock_client.post.assert_not_called()


def _silence(matchers: list[dict], comment: str = "c") -> dict:
    return {
        "matchers": matchers,
        "startsAt": "2026-01-01T00:00:00Z",
        "endsAt": "2026-12-31T00:00:00Z",
        "createdBy": "tester",
        "comment": comment,
    }


def _m(name, value, is_regex=False, is_equal=True) -> dict:
    return {"name": name, "value": value, "isRegex": is_regex, "isEqual": is_equal}


class TestListSilencesLabelFilter:
    """list_silences can be limited to silences that select a label."""

    @pytest.fixture
    def silence_data(self):
        return {
            "silences": {
                "c1": {
                    "s-platform": _silence(
                        [_m("alertname", "A"), _m("team", "platform")],
                        "platform silence",
                    ),
                    "s-other": _silence([_m("team", "other")], "other silence"),
                    "s-regex": _silence(
                        [_m("team", "pla.*", is_regex=True)], "regex silence"
                    ),
                    "s-negated": _silence(
                        [_m("team", "platform", is_equal=False)], "negated silence"
                    ),
                    "s-noteam": _silence([_m("alertname", "B")], "no team silence"),
                },
                "c2": {"s-c2": _silence([_m("team", "other")], "c2 silence")},
            }
        }

    @pytest.mark.asyncio
    async def test_filters_by_team_matcher(self, env_setup, silence_data):
        patcher, mock_client = _mock_karma(silence_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_silences(label_name="team", label_value="platform")

        assert "platform silence" in result
        assert "regex silence" in result  # anchored regex pla.* matches 'platform'
        assert "other silence" not in result
        assert "c2 silence" not in result
        # a negative matcher excludes the team, it does not select it
        assert "negated silence" not in result
        assert "no team silence" not in result
        assert "Total: 2 active silences" in result

    @pytest.mark.asyncio
    async def test_label_filter_is_case_insensitive_on_plain_values(
        self, env_setup, silence_data
    ):
        patcher, mock_client = _mock_karma(silence_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_silences(label_name="TEAM", label_value="PLATFORM")

        assert "platform silence" in result

    @pytest.mark.asyncio
    async def test_label_filter_combines_with_cluster(self, env_setup, silence_data):
        patcher, mock_client = _mock_karma(silence_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_silences(
                cluster="c2", label_name="team", label_value="other"
            )

        assert "c2 silence" in result
        assert "other silence" not in result

    @pytest.mark.asyncio
    async def test_no_matching_silence(self, env_setup, silence_data):
        patcher, mock_client = _mock_karma(silence_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_silences(label_name="team", label_value="ghost")

        assert "No active silences found for team=ghost" in result

    @pytest.mark.asyncio
    async def test_long_matcher_lists_are_flagged_as_truncated(self, env_setup):
        matchers = [_m(f"label{i}", "x") for i in range(5)] + [_m("team", "platform")]
        patcher, mock_client = _mock_karma(
            {"silences": {"c1": {"s1": _silence(matchers, "many matchers")}}}
        )
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_silences()

        assert "... and 3 more matchers" in result


def _held_back_alert(instance: str, team: str | None = None) -> dict:
    labels = [{"name": "instance", "value": instance}]
    if team:
        labels.append({"name": "team", "value": team})
    return {
        "annotations": [],
        "labels": labels,
        "startsAt": "2025-09-04T09:30:00Z",
        "state": "active",
        "alertmanager": [{"cluster": "c1", "name": "am", "state": "active"}],
        "receiver": "web.hook",
        "id": f"id-{instance}",
    }


def _truncated_group(alertname, team, total, alerts) -> dict:
    labels = [{"name": "alertname", "value": alertname}]
    if team:
        labels.append({"name": "team", "value": team})
    return {
        "receiver": "web.hook",
        "labels": labels,
        "alerts": alerts,
        "id": f"group-{alertname}",
        "totalAlerts": total,
    }


@pytest.fixture
def truncated_data():
    """Karma cut every group to a few alerts (totalAlerts > alerts fetched)."""
    return {
        "status": "success",
        "upstreams": {"instances": []},
        "grids": [
            {
                "labelName": "",
                "labelValue": "",
                "alertGroups": [
                    # team is a group label and matches: held-back alerts match too
                    _truncated_group(
                        "DiskFull", "platform", 4, [_held_back_alert("10.0.0.1")]
                    ),
                    # team is a group label with another value: held-back cannot match
                    _truncated_group(
                        "QueueLag", "other", 3, [_held_back_alert("10.0.0.2")]
                    ),
                    # no team on the group: the match is per alert, held-back unknown
                    _truncated_group(
                        "Mixed",
                        None,
                        5,
                        [
                            _held_back_alert("10.0.0.3", "platform"),
                            _held_back_alert("10.0.0.4", "other"),
                        ],
                    ),
                    # no team on the group and nothing fetched matches
                    _truncated_group(
                        "Hidden", None, 3, [_held_back_alert("10.0.0.5", "other")]
                    ),
                ],
            }
        ],
    }


class TestLabelFilterWithTruncation:
    """A label filter must not hide that Karma held alerts back (group_limit)."""

    def test_group_label_match_keeps_total_alerts(self, truncated_data):
        result = apply_label_filter(truncated_data, "team", "platform")

        groups = {g["id"]: g for grid in result["grids"] for g in grid["alertGroups"]}
        assert groups["group-DiskFull"]["totalAlerts"] == 4
        # per-alert match: held-back alerts cannot be checked, so none are claimed
        assert groups["group-Mixed"]["totalAlerts"] == 1
        assert "group-QueueLag" not in groups
        assert "group-Hidden" not in groups

    def test_unmatched_held_back_alerts_are_reported_unchecked(self, truncated_data):
        result = apply_label_filter(truncated_data, "team", "platform")

        # DiskFull matches on the group label (exact), QueueLag cannot match
        assert result["labelFilterUnchecked"] == {"Mixed": 3, "Hidden": 2}

    def test_no_filter_adds_nothing(self, truncated_data):
        assert apply_label_filter(truncated_data, "", "") is truncated_data
        assert "labelFilterUnchecked" not in truncated_data

    @pytest.mark.asyncio
    async def test_list_active_alerts_keeps_the_group_truncation_warning(
        self, env_setup, truncated_data
    ):
        patcher, mock_client = _mock_karma(truncated_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_active_alerts(label_name="team", label_value="platform")

        assert "DiskFull (1 instance)" in result
        assert "3 more not fetched (group_limit=" in result
        assert "QueueLag" not in result

    @pytest.mark.asyncio
    async def test_list_active_alerts_warns_about_unchecked_alerts(
        self, env_setup, truncated_data
    ):
        patcher, mock_client = _mock_karma(truncated_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_active_alerts(label_name="team", label_value="platform")

        assert "5 alerts (any state) were not fetched" in result
        assert "could not be checked against team=platform" in result
        assert "Mixed: 3 not fetched" in result
        assert "Hidden: 2 not fetched" in result
        # held-back alerts of the other team's group are not reported
        assert "QueueLag: " not in result

    @pytest.mark.asyncio
    async def test_unfiltered_output_has_no_unchecked_note(
        self, env_setup, truncated_data
    ):
        patcher, mock_client = _mock_karma(truncated_data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_active_alerts()

        assert "could not be checked" not in result

    @pytest.mark.asyncio
    async def test_list_alerts_marks_the_display_limit_for_a_filtered_group(
        self, env_setup
    ):
        alerts = [_held_back_alert(f"10.0.1.{i}") for i in range(12)]
        data = {
            "grids": [
                {"alertGroups": [_truncated_group("DiskFull", "platform", 12, alerts)]}
            ]
        }
        patcher, mock_client = _mock_karma(data)
        with patcher as mock_client_class:
            mock_client_class.return_value.__aenter__.return_value = mock_client
            result = await list_alerts(label_name="team", label_value="platform")

        assert "Found 12 alerts" in result
        assert "... and 2 more DiskFull alerts" in result

    def test_shared_label_match_resets_total_and_counts_unchecked(self):
        """Shared labels are computed over the returned alerts only, so a shared
        match cannot vouch for the alerts Karma held back."""
        group = _truncated_group("Shared", None, 6, [_held_back_alert("10.0.2.1")])
        group["shared"] = {"labels": [{"name": "team", "value": "platform"}]}
        data = {"grids": [{"alertGroups": [group]}]}

        result = apply_label_filter(data, "team", "platform")

        kept = result["grids"][0]["alertGroups"][0]
        assert len(kept["alerts"]) == 1
        assert kept["totalAlerts"] == 1
        assert result["labelFilterUnchecked"] == {"Shared": 5}

    def test_group_label_key_is_matched_case_insensitively(self):
        group = _truncated_group("Cased", None, 4, [_held_back_alert("10.0.2.2")])
        group["labels"].append({"name": "Team", "value": "Platform"})
        data = {"grids": [{"alertGroups": [group]}]}

        result = apply_label_filter(data, "team", "platform")

        assert result["grids"][0]["alertGroups"][0]["totalAlerts"] == 4
        assert "labelFilterUnchecked" not in result

    def test_matching_group_without_fetched_alerts_keeps_its_warning(self):
        group = _truncated_group("Empty", "platform", 5, [])
        data = {"grids": [{"alertGroups": [group]}]}

        result = apply_label_filter(data, "team", "platform")

        kept = result["grids"][0]["alertGroups"][0]
        assert kept["alerts"] == []
        assert kept["totalAlerts"] == 5


KARMA_BASE = "https://karma.test"
SILENCE_ID = "abcdef12-1111-2222-3333-444444444444"


def _upstream(name, cluster=None, uri=None, readonly=False):
    return {
        "name": name,
        "cluster": cluster or name,
        "uri": uri if uri is not None else f"./proxy/alertmanager/{name}",
        "readonly": readonly,
    }


def _silence_karma_data(upstreams=None):
    return {
        "upstreams": {
            "instances": upstreams or [_upstream("eu-prod-1"), _upstream("us-prod-1")]
        },
        "silences": {
            "eu-prod-1": {
                SILENCE_ID: {"comment": "planned work", "createdBy": "ops"},
                "abcdef12-0000-0000-0000-000000000000": {},
                "aaaaaaaa-1111-2222-3333-444444444444": {},
            }
        },
    }


class _SilenceClient:
    """Fake Karma: serves alerts.json and records every write."""

    def __init__(self, data, write_status=200, write_json=None):
        self.data = data
        self.write_status = write_status
        self.write_json = {"silenceID": "new-id"} if write_json is None else write_json
        self.calls = []

    async def post(self, url, json=None, **kwargs):
        self.calls.append(("POST", url, json))
        if url.endswith("/alerts.json"):
            return httpx.Response(200, json=self.data)
        return httpx.Response(self.write_status, json=self.write_json)

    async def delete(self, url, **kwargs):
        self.calls.append(("DELETE", url, None))
        return httpx.Response(self.write_status, text="")

    @property
    def writes(self):
        return [c for c in self.calls if not c[1].endswith("/alerts.json")]


async def _silence_call(tool, client, monkeypatch, **kwargs):
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def fake_client():
        yield client

    monkeypatch.setattr("karma_mcp.server.karma_client", fake_client)
    monkeypatch.setattr("karma_mcp.server.KARMA_URL", KARMA_BASE)
    return await tool(**kwargs)


class TestSilenceInputParsing:
    @pytest.mark.parametrize(
        ("text", "minutes"), [("30m", 30), ("2h", 120), ("1d", 1440), (" 2H ", 120)]
    )
    def test_duration(self, text, minutes):
        assert parse_silence_duration(text).total_seconds() == minutes * 60

    @pytest.mark.parametrize(
        "text", ["", "2", "h", "0m", "8d", "169h", "-1h", "1w", "99999999999999d"]
    )
    def test_bad_duration_is_an_error_message(self, text):
        assert isinstance(parse_silence_duration(text), str)

    def test_matchers(self):
        assert parse_silence_matchers("team=platform, namespace = x") == [
            {"name": "team", "value": "platform", "isRegex": False, "isEqual": True},
            {"name": "namespace", "value": "x", "isRegex": False, "isEqual": True},
        ]
        assert parse_silence_matchers("") == []

    @pytest.mark.parametrize("text", ["team", "=x", "team=", "a!=b", "a=~b.*", "a=b,c"])
    def test_malformed_matcher_is_rejected_not_dropped(self, text):
        assert isinstance(parse_silence_matchers(text), str)


class TestFindAlertmanagerUpstream:
    upstreams = [
        _upstream("eu-prod-1"),
        _upstream("eu-prod-2"),
        _upstream("am-a", cluster="ha"),
        _upstream("am-b", cluster="ha"),
    ]

    def test_exact_name_wins_over_substring(self):
        found, error = find_alertmanager_upstream(self.upstreams, "eu-prod-1")
        assert error is None and found["name"] == "eu-prod-1"

    def test_unique_substring(self):
        found, _ = find_alertmanager_upstream(self.upstreams, "prod-2")
        assert found["name"] == "eu-prod-2"

    def test_shared_cluster_name_is_ambiguous(self):
        found, error = find_alertmanager_upstream(self.upstreams, "ha")
        assert found is None
        assert "am-a" in error and "am-b" in error

    def test_ambiguous_substring(self):
        found, error = find_alertmanager_upstream(self.upstreams, "eu-prod")
        assert found is None and "eu-prod-1" in error

    def test_unknown_and_empty(self):
        assert find_alertmanager_upstream(self.upstreams, "nope")[0] is None
        assert find_alertmanager_upstream(self.upstreams, " ")[0] is None


class TestAlertmanagerWriteBase:
    def test_relative_uri_goes_through_karma(self, monkeypatch):
        monkeypatch.setattr("karma_mcp.server.KARMA_URL", "https://h.test/karma/")
        base, error = alertmanager_write_base(_upstream("a1"))
        assert error is None
        assert base == "https://h.test/karma/proxy/alertmanager/a1"

    def test_absolute_uri_is_never_written_to(self):
        base, error = alertmanager_write_base(
            _upstream("a1", uri="http://am.internal:9093")
        )
        assert base is None and "does not proxy" in error

    def test_readonly_upstream(self):
        base, error = alertmanager_write_base(_upstream("a1", readonly=True))
        assert base is None and "read-only" in error

    @pytest.mark.parametrize(
        "uri",
        ["//evil/x", "./../x", "proxy/..", "/abs/path", "./proxy/a?x=1", "./p#f"],
    )
    @pytest.mark.parametrize("karma_url", ["https://h.test/karma", "https://h.test"])
    def test_uri_outside_karma_is_never_written_to(self, monkeypatch, uri, karma_url):
        monkeypatch.setattr("karma_mcp.server.KARMA_URL", karma_url)
        base, error = alertmanager_write_base(_upstream("a1", uri=uri))
        assert base is None and "does not proxy" in error


class TestCreateSilence:
    @pytest.mark.asyncio
    async def test_creates_through_the_karma_proxy(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            create_silence,
            client,
            monkeypatch,
            cluster="eu-prod-1",
            alertname="DiskFull",
            duration="30m",
            comment="maintenance",
            matchers="namespace=db",
        )

        assert "Silence created in eu-prod-1" in result
        assert "new-id" in result
        [(method, url, body)] = client.writes
        assert method == "POST"
        assert url == f"{KARMA_BASE}/proxy/alertmanager/eu-prod-1/api/v2/silences"
        assert [m["name"] for m in body["matchers"]] == ["alertname", "namespace"]
        assert body["matchers"][0]["value"] == "DiskFull"
        assert body["createdBy"] == "karma-mcp"
        assert body["comment"] == "maintenance"
        assert body["startsAt"].endswith("Z") and body["endsAt"].endswith("Z")

    @pytest.mark.asyncio
    async def test_off_switch_does_nothing(self, monkeypatch):
        monkeypatch.setenv("KARMA_SILENCE_WRITES", "off")
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            create_silence, client, monkeypatch, cluster="eu-prod-1", alertname="X"
        )
        assert "disabled" in result
        assert client.calls == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"duration": "9d"},
            {"matchers": "broken"},
            {"alertname": " "},
        ],
    )
    async def test_invalid_input_is_rejected_before_any_request(
        self, monkeypatch, kwargs
    ):
        client = _SilenceClient(_silence_karma_data())
        args = {"cluster": "eu-prod-1", "alertname": "DiskFull", **kwargs}
        await _silence_call(create_silence, client, monkeypatch, **args)
        assert client.calls == []

    @pytest.mark.asyncio
    async def test_readonly_and_unproxied_upstreams_are_not_written(self, monkeypatch):
        for upstream in (
            _upstream("am1", readonly=True),
            _upstream("am1", uri="http://am.internal:9093"),
        ):
            client = _SilenceClient(_silence_karma_data([upstream]))
            result = await _silence_call(
                create_silence, client, monkeypatch, cluster="am1", alertname="X"
            )
            assert "Silence created" not in result
            assert client.writes == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [401, 403, 404, 405, 500])
    async def test_failure_says_nothing_was_changed(self, monkeypatch, status):
        client = _SilenceClient(_silence_karma_data(), write_status=status)
        result = await _silence_call(
            create_silence, client, monkeypatch, cluster="eu-prod-1", alertname="X"
        )
        assert f"Karma answered {status}" in result
        assert "Nothing was changed" in result
        assert "Silence created" not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("write_json", [{}, [], "ok"])
    async def test_answer_without_silence_id_is_not_a_success(
        self, monkeypatch, write_json
    ):
        client = _SilenceClient(_silence_karma_data(), write_json=write_json)
        result = await _silence_call(
            create_silence, client, monkeypatch, cluster="eu-prod-1", alertname="X"
        )
        assert "Silence created" not in result
        assert "without a silence ID" in result

    @pytest.mark.asyncio
    async def test_timeout_on_write_says_outcome_is_unknown(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data())

        async def timeout(url, json=None, **kwargs):
            if url.endswith("/alerts.json"):
                return httpx.Response(200, json=client.data)
            raise httpx.ReadTimeout("timed out")

        client.post = timeout
        result = await _silence_call(
            create_silence, client, monkeypatch, cluster="eu-prod-1", alertname="X"
        )
        assert "may or may not have been created" in result

    @pytest.mark.asyncio
    async def test_ambiguous_cluster_writes_nothing(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            create_silence, client, monkeypatch, cluster="prod-1", alertname="X"
        )
        assert "matches several Alertmanagers" in result
        assert client.writes == []


class TestDeleteSilence:
    @pytest.mark.asyncio
    async def test_expires_by_unique_prefix_through_the_proxy(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id="abcdef12-11",
            cluster="eu-prod-1",
        )

        assert "Silence expired" in result and SILENCE_ID in result
        assert "planned work" in result
        assert client.writes == [
            (
                "DELETE",
                f"{KARMA_BASE}/proxy/alertmanager/eu-prod-1/api/v2/silence/{SILENCE_ID}",
                None,
            )
        ]

    @pytest.mark.asyncio
    async def test_ambiguous_prefix_deletes_nothing(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id="abcdef12",
            cluster="eu-prod-1",
        )
        assert "matches 2 silences" in result
        assert client.writes == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("silence_id", ["short", "ffffffff-0000"])
    async def test_short_or_unknown_id_deletes_nothing(self, monkeypatch, silence_id):
        client = _SilenceClient(_silence_karma_data())
        await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id=silence_id,
            cluster="eu-prod-1",
        )
        assert client.writes == []

    @pytest.mark.asyncio
    async def test_full_id_is_deleted_even_if_karma_has_not_listed_it_yet(
        self, monkeypatch
    ):
        new_id = "deadbeef-1111-2222-3333-444444444444"
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id=new_id,
            cluster="eu-prod-1",
        )

        assert "Silence expired" in result
        assert client.writes == [
            (
                "DELETE",
                f"{KARMA_BASE}/proxy/alertmanager/eu-prod-1/api/v2/silence/{new_id}",
                None,
            )
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "silence_id", [f"  {SILENCE_ID.upper()} ", SILENCE_ID.upper()[:11]]
    )
    async def test_id_case_and_whitespace_are_ignored(self, monkeypatch, silence_id):
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id=silence_id,
            cluster="eu-prod-1",
        )
        assert "Silence expired" in result
        assert client.writes == [
            (
                "DELETE",
                f"{KARMA_BASE}/proxy/alertmanager/eu-prod-1/api/v2/silence/{SILENCE_ID}",
                None,
            )
        ]

    @pytest.mark.asyncio
    async def test_36_char_non_uuid_needs_the_lookup(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id="abcdef12/1111/2222/3333/444444444444",
            cluster="eu-prod-1",
        )
        assert "not found" in result
        assert client.writes == []

    @pytest.mark.asyncio
    async def test_unknown_full_id_is_a_404_from_alertmanager(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data(), write_status=404)
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id="deadbeef-1111-2222-3333-444444444444",
            cluster="eu-prod-1",
        )
        assert "Karma answered 404" in result and "Nothing was changed" in result

    @pytest.mark.asyncio
    async def test_unknown_prefix_mentions_that_karma_data_can_lag(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id="ffffffff",
            cluster="eu-prod-1",
        )
        assert "can lag" in result
        assert client.writes == []

    @pytest.mark.asyncio
    async def test_failure_says_nothing_was_changed(self, monkeypatch):
        client = _SilenceClient(_silence_karma_data(), write_status=403)
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id=SILENCE_ID,
            cluster="eu-prod-1",
        )
        assert "Karma answered 403" in result and "Nothing was changed" in result

    @pytest.mark.asyncio
    async def test_off_switch_does_nothing(self, monkeypatch):
        monkeypatch.setenv("KARMA_SILENCE_WRITES", "off")
        client = _SilenceClient(_silence_karma_data())
        result = await _silence_call(
            delete_silence,
            client,
            monkeypatch,
            silence_id=SILENCE_ID,
            cluster="eu-prod-1",
        )
        assert "disabled" in result and client.calls == []
