"""CE-16 lifecycle controls for fictional connected workspaces."""
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BeforeValidator, Field

from app.models.event import StrictModel

AuditAction = Literal["workspace_created", "workspace_migrated", "report_accepted",
                      "incident_updated", "assistance_answered", "recovery_updated",
                      "alert_acknowledged", "intake_withdrawn", "retention_shortened"]


def explicit_true(value):
    if value is not True:
        raise ValueError("Explicit boolean confirmation required")
    return value


Confirmed = Annotated[Literal[True], BeforeValidator(explicit_true)]


class WorkspacePrivacy(StrictModel):
    revision: int = Field(ge=0)
    policy_started_at: AwareDatetime
    expires_at: AwareDatetime
    intake_withdrawn_at: AwareDatetime | None = None
    expired: bool = False


class AuditEntry(StrictModel):
    action: AuditAction
    recorded_at: AwareDatetime


class PrivacyView(StrictModel):
    workspace_id: UUID
    privacy: WorkspacePrivacy
    workspace_revision: int = Field(ge=0)
    report_count: int = Field(ge=0, le=50)
    recent_audit: list[AuditEntry] = Field(max_length=50)


class WithdrawIntake(StrictModel):
    expected_privacy_revision: int = Field(ge=0)
    confirm_withdraw: Confirmed


def strict_days(value):
    if type(value) is not int:
        raise ValueError("Integer retention window required")
    return value


class ShortenRetention(StrictModel):
    expected_privacy_revision: int = Field(ge=0)
    days_from_now: Annotated[Literal[1, 7], BeforeValidator(strict_days)]
    confirm_shorten: Confirmed


class DeleteWorkspace(StrictModel):
    confirm_workspace_id: UUID
    expected_workspace_revision: int = Field(ge=0)
    expected_privacy_revision: int = Field(ge=0)
    confirm_delete: Confirmed


class DeletionReceipt(StrictModel):
    workspace_id: UUID
    deleted_at: AwareDatetime
    report_count: int = Field(ge=0, le=50)
    deletion: Literal["logical_workspace_purge"] = "logical_workspace_purge"
