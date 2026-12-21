"""An exception is a time-bound decision for an existing subject."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from appsec_remediation_hub.application import service
from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.domain.entities import FindingGroup
from appsec_remediation_hub.domain.enums import (
    Category,
    ExceptionDecisionType,
    ExceptionStatus,
    GroupStatus,
    PriorityClass,
)
from appsec_remediation_hub.infrastructure.config import Settings

AT = datetime(2030, 1, 1, tzinfo=UTC)
END = AT + timedelta(days=1)
RISK = ExceptionDecisionType.RISK_ACCEPTED


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppService:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(service, "utc_now", lambda: AT)
    instance = AppService(Settings(database_url="sqlite:///local.db"))
    instance.store.create_schema()
    instance.store.add_group(
        FindingGroup(
            id="group",
            title="test",
            category=Category.MANUAL,
            fingerprint="case",
            status=GroupStatus.OPEN,
            priority_class=PriorityClass.CRITICAL_NOW,
        )
    )
    return instance


@pytest.mark.parametrize(
    ("target", "end", "reason", "owner"),
    [
        ("absent", END, "need time", "ops"),
        ("group", AT, "time", "ops"),
        ("group", AT - timedelta(days=1), "time", "ops"),
        ("group", END, " ", "ops"),
        ("group", END, "time", " "),
        ("group", END.replace(tzinfo=None), "need time", "ops"),
    ],
)
def test_invalid_requests(
    hub: AppService, target: str, end: datetime, reason: str, owner: str
) -> None:
    with pytest.raises(ValueError, match=r"active group|future timestamp|owner"):
        hub.request_exception(target, RISK, end, reason, owner)
    assert not hub.store.list_exceptions()


@pytest.mark.parametrize(
    ("approver", "control"), [(" ", "control"), (" OPS ", "control"), ("reviewer", " ")]
)
def test_decision_fields(hub: AppService, approver: str, control: str) -> None:
    record = hub.request_exception("group", RISK, END, "maintenance", "ops")
    with pytest.raises(ValueError, match=r"approver|control"):
        hub.approve_exception(record.id, approver, control)
    assert hub.store.get_exception(record.id) == record


@pytest.mark.parametrize("condition", ["expired", "closed", "no owner", "changed subject"])
def test_decision_rechecks_target(
    hub: AppService, monkeypatch: pytest.MonkeyPatch, condition: str
) -> None:
    record = hub.request_exception("group", RISK, END, "maintenance", "ops")
    (group,) = hub.store.list_groups()
    if condition == "expired":
        monkeypatch.setattr(service, "utc_now", lambda: END)
    else:
        fields = {
            "closed": {"status": GroupStatus.CLOSED},
            "no owner": {"owner": " "},
            "changed subject": {"fingerprint": "new"},
        }
        hub.store.add_group(group.model_copy(update=fields[condition]))
    with pytest.raises(ValueError, match=r"future timestamp|active group|owner|subject"):
        hub.approve_exception(record.id, "reviewer", "control")


@pytest.mark.parametrize("closed", [False, True])
def test_expiry_returns_once_without_counting_a_recurrence(
    hub: AppService, monkeypatch: pytest.MonkeyPatch, closed: bool
) -> None:
    record = hub.request_exception("group", RISK, END, "maintenance", "ops")
    approved = hub.approve_exception(record.id, "reviewer", "control")
    assert approved.status == ExceptionStatus.APPROVED
    with pytest.raises(ValueError, match=r"active group|requested"):
        hub.approve_exception(record.id, "reviewer", "control")
    (group,) = hub.store.list_groups()
    assert group.status == GroupStatus.ACCEPTED_RISK
    if closed:
        hub.store.add_group(group.model_copy(update={"status": GroupStatus.CLOSED}))
    assert not hub.create_tasks()
    assert not hub.reconcile_exceptions()
    monkeypatch.setattr(service, "utc_now", lambda: END)
    assert len(hub.reconcile_exceptions()) == 1
    assert not hub.reconcile_exceptions()
    (group,) = hub.store.list_groups()
    assert group.reopened_count == 0
    assert group.status == (GroupStatus.CLOSED if closed else GroupStatus.OPEN)
    assert len(hub.store.list_tasks()) == (0 if closed else 1)


def test_failed_approval_cannot_change_group(
    hub: AppService, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = hub.request_exception("group", RISK, END, "maintenance", "ops")

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("audit")

    monkeypatch.setattr(hub, "_audit", fail)
    with pytest.raises(RuntimeError):
        hub.approve_exception(record.id, "reviewer", "control")
    assert hub.store.get_exception(record.id) == record
    assert hub.store.get_group("group").status == GroupStatus.OPEN
