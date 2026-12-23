"""Structured local demo assistance; never accept secret values or raw conversation."""
from typing import Literal
from uuid import UUID
from pydantic import AwareDatetime, Field
from app.models.event import StrictModel
from app.models.investigation import Priority

QuestionId = Literal["sensitive_shared", "unrecognized_payment", "ongoing_contact", "provider_contacted"]
Choice = Literal["yes", "no", "unsure"]
Stage = Literal["insufficient_evidence", "reported_sensitive_request", "reported_disclosure", "reported_unrecognized_payment"]


class AnswerInput(StrictModel):
    answer_id: UUID
    question_id: QuestionId
    choice: Choice
    expected_revision: int = Field(ge=0)


class AnswerRecord(StrictModel):
    answer_id: UUID
    question_id: QuestionId
    choice: Choice
    recorded_at: AwareDatetime


class AssistanceQuestion(StrictModel):
    question_id: QuestionId
    prompt: str
    choices: list[Choice] = Field(default_factory=lambda: ["yes", "no", "unsure"])


class AssistanceAction(StrictModel):
    code: str
    instruction: str
    basis: list[str]
    source_reference: str | None = None


class AssistanceState(StrictModel):
    workspace_id: UUID
    event_id: UUID
    candidate_incident_id: UUID | None = None
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    policy_version: Literal["1.0"] = "1.0"
    verdict: Literal["unverified"] = "unverified"
    revision: int = Field(ge=0)
    stage: Stage
    priority: Priority
    question: AssistanceQuestion | None
    answers: list[AnswerRecord]
    actions: list[AssistanceAction]
    observations: list[str]
    recovery_review_recommended: bool
