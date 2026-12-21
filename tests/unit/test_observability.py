from __future__ import annotations

from datetime import timedelta

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import AuditEvent, utc_now
from appsec_remediation_hub.infrastructure.config import Settings
from appsec_remediation_hub.infrastructure.observability.logging import REDACTED, redact


def test_log_redaction_masks_sensitive_keys_recursively() -> None:
    event = {
        "event": "ingest",
        "api_key": "sample-value-for-redaction-test",
        "payload": {
            "secret": "sample-value-for-redaction-test",
            "findings": [{"authorization": "Bearer sample-value-for-redaction-test"}],
        },
    }

    redacted = redact(None, "info", event)
    serialized = str(redacted)

    assert redacted["api_key"] == REDACTED
    assert redacted["payload"]["secret"] == REDACTED
    assert redacted["payload"]["findings"][0]["authorization"] == REDACTED
    assert "sample-value-for-redaction-test" not in serialized


def test_audit_list_filters_by_since_and_action(tmp_path) -> None:  # type: ignore[no-untyped-def]
    service = AppService(Settings(database_url=f"sqlite:///{tmp_path / 'arh.db'}"))
    service.init_workspace()
    service.store.add_audit_event(
        AuditEvent(
            id="AUD-old",
            event="findings.normalize",
            subject_type="ingestion_run",
            subject_id="RUN-1",
            created_at=utc_now() - timedelta(days=2),
        )
    )
    service.store.add_audit_event(
        AuditEvent(
            id="AUD-new",
            event="findings.correlate",
            subject_type="finding_group",
            subject_id="all",
            created_at=utc_now(),
        )
    )

    events = service.list_audit_events(since="1d", action="findings.correlate")

    assert [event.id for event in events] == ["AUD-new"]
