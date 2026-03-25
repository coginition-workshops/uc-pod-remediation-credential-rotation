"""Tests for RotationMonitorAgent.detect_emergency_rotations."""

from datetime import datetime, timedelta
from unittest.mock import MagicMock

from src.agents.rotation_monitor import RotationMonitorAgent
from src.models.credential import EmergencyRotation
from src.models.service_account import ServiceAccount, ServiceAccountInventory


def _make_agent(accounts: list[ServiceAccount]) -> RotationMonitorAgent:
    """Build a RotationMonitorAgent with a pre-populated inventory (no file I/O)."""
    agent = RotationMonitorAgent.__new__(RotationMonitorAgent)
    agent.k8s = MagicMock()
    agent.inventory = ServiceAccountInventory(accounts=accounts)
    agent.active_rotations = {}
    return agent


class TestDetectEmergencyRotations:
    """Unit tests for detect_emergency_rotations."""

    def test_flags_rotation_well_before_next_window(self):
        """A rotation that happened far before the next cron window is flagged."""
        # Cron: "0 2 1 */3 *" → fires at 02:00 on the 1st of every 3rd month.
        # If last_rotated_at is 2026-01-15 (mid-January) and the next cron
        # window is 2026-04-01 02:00, the gap is ~76 days (>> 24 h).
        account = ServiceAccount(
            name="sa-payment-service",
            namespace="production",
            secret_names=["payment-db-credentials", "payment-api-key"],
            linked_deployments=["payment-service", "payment-worker"],
            rotation_schedule_cron="0 2 1 */3 *",
            last_rotated_at=datetime(2026, 1, 15, 2, 0, 0),
        )
        agent = _make_agent([account])

        results = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 3, 25, 12, 0, 0),
        )

        assert len(results) == 2  # one per secret
        assert all(isinstance(r, EmergencyRotation) for r in results)
        assert results[0].service_account == "sa-payment-service"
        assert results[0].secret_name == "payment-db-credentials"
        assert results[1].secret_name == "payment-api-key"
        assert all(r.hours_before_window > 24.0 for r in results)
        assert results[0].linked_deployments == ["payment-service", "payment-worker"]

    def test_does_not_flag_rotation_within_window(self):
        """A rotation right at (or very close to) the cron window is NOT flagged."""
        # Cron: "0 2 1 */3 *" → next window: 2026-04-01 02:00
        # If last_rotated_at = 2026-04-01 01:50, gap is only 10 minutes.
        account = ServiceAccount(
            name="sa-order-service",
            namespace="production",
            secret_names=["order-db-credentials"],
            linked_deployments=["order-service"],
            rotation_schedule_cron="0 2 1 */3 *",
            last_rotated_at=datetime(2026, 4, 1, 1, 50, 0),
        )
        agent = _make_agent([account])

        results = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 4, 1, 3, 0, 0),
        )

        assert results == []

    def test_skips_accounts_without_last_rotated_at(self):
        """Accounts with no last_rotated_at should be silently skipped."""
        account = ServiceAccount(
            name="sa-new-service",
            namespace="production",
            secret_names=["new-secret"],
            linked_deployments=["new-service"],
            rotation_schedule_cron="0 2 1 */3 *",
            last_rotated_at=None,
        )
        agent = _make_agent([account])

        results = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 3, 25, 12, 0, 0),
        )

        assert results == []

    def test_custom_threshold_hours(self):
        """The threshold_hours parameter is respected."""
        # Cron: "0 0 * * *" → daily at midnight.
        # last_rotated_at = 2026-03-24 12:00 → next window = 2026-03-25 00:00.
        # Gap = 12 hours.  Default 24-h threshold would NOT flag it, but a
        # custom 6-h threshold SHOULD.
        account = ServiceAccount(
            name="sa-daily-service",
            namespace="staging",
            secret_names=["daily-secret"],
            linked_deployments=["daily-app"],
            rotation_schedule_cron="0 0 * * *",
            last_rotated_at=datetime(2026, 3, 24, 12, 0, 0),
        )
        agent = _make_agent([account])

        # With default 24-h threshold → not flagged (gap is 12 h)
        results_default = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 3, 25, 1, 0, 0),
        )
        assert results_default == []

        # With 6-h threshold → flagged (12 > 6)
        results_custom = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 3, 25, 1, 0, 0),
            threshold_hours=6.0,
        )
        assert len(results_custom) == 1
        assert results_custom[0].hours_before_window == 12.0

    def test_multiple_accounts_mixed(self):
        """Only accounts whose gap exceeds the threshold are returned."""
        emergency_account = ServiceAccount(
            name="sa-emergency",
            namespace="production",
            secret_names=["emerg-secret"],
            linked_deployments=["emerg-deploy"],
            rotation_schedule_cron="0 2 1 */3 *",
            # Rotated mid-month → large gap to next quarterly window
            last_rotated_at=datetime(2026, 1, 15, 10, 0, 0),
        )
        normal_account = ServiceAccount(
            name="sa-normal",
            namespace="production",
            secret_names=["normal-secret"],
            linked_deployments=["normal-deploy"],
            # Daily cron: next window is only ~24 h after last_rotated_at
            rotation_schedule_cron="0 0 * * *",
            # Rotated right at midnight → next window is tomorrow midnight (24 h gap, not > 24)
            last_rotated_at=datetime(2026, 4, 1, 0, 0, 0),
        )
        agent = _make_agent([emergency_account, normal_account])

        results = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 4, 2, 0, 0, 0),
        )

        assert len(results) == 1
        assert results[0].service_account == "sa-emergency"

    def test_emergency_rotation_fields_populated(self):
        """Verify all fields of the EmergencyRotation dataclass are set correctly."""
        account = ServiceAccount(
            name="sa-auth-provider",
            namespace="production",
            secret_names=["auth-signing-key"],
            linked_deployments=["auth-service", "token-refresh-service"],
            rotation_schedule_cron="0 3 1 */1 *",
            # Monthly cron at 03:00 on the 1st.  Rotated on Feb 10 → next
            # window is Mar 1 03:00 → gap ≈ 19 days.
            last_rotated_at=datetime(2026, 2, 10, 3, 0, 0),
        )
        agent = _make_agent([account])

        results = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 3, 25, 0, 0, 0),
        )

        assert len(results) == 1
        er = results[0]
        assert er.service_account == "sa-auth-provider"
        assert er.secret_name == "auth-signing-key"
        assert er.namespace == "production"
        assert er.last_rotated_at == datetime(2026, 2, 10, 3, 0, 0)
        assert er.next_scheduled_window == datetime(2026, 3, 1, 3, 0, 0)
        assert er.hours_before_window > 24.0
        assert er.linked_deployments == ["auth-service", "token-refresh-service"]

    def test_empty_inventory(self):
        """An empty inventory yields no emergency rotations."""
        agent = _make_agent([])

        results = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 3, 25, 12, 0, 0),
        )

        assert results == []

    def test_rotation_exactly_at_threshold_boundary(self):
        """A gap exactly equal to the threshold should NOT be flagged (> not >=)."""
        # Cron: "0 0 * * *" → daily at midnight.
        # last_rotated_at = midnight minus exactly 24 hours = previous midnight.
        # Gap = exactly 24 h.  Should NOT be flagged with threshold=24.
        account = ServiceAccount(
            name="sa-boundary",
            namespace="production",
            secret_names=["boundary-secret"],
            linked_deployments=["boundary-deploy"],
            rotation_schedule_cron="0 0 * * *",
            last_rotated_at=datetime(2026, 3, 24, 0, 0, 0),
        )
        agent = _make_agent([account])

        results = agent.detect_emergency_rotations(
            reference_time=datetime(2026, 3, 25, 1, 0, 0),
            threshold_hours=24.0,
        )

        assert results == []
