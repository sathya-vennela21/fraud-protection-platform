"""Strict, privacy-minimised records for threat-intelligence inputs."""
import ipaddress
import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Indicator(StrictModel):
    kind: Literal["domain", "ip", "sha256"]
    value: Annotated[str, StringConstraints(min_length=1, max_length=253)]

    @field_validator("value")
    @classmethod
    def normalize_value(cls, value: str, info):
        if info.data.get("kind") == "ip":
            if "%" in value:
                raise ValueError("Scoped IP addresses are not accepted")
            return ipaddress.ip_address(value).compressed
        if info.data.get("kind") == "sha256":
            if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
                raise ValueError("Expected a SHA-256 digest")
            return value.lower()
        if any(char in value for char in "/:@?#") or any(char.isspace() for char in value):
            raise ValueError("Store a hostname only, not a URL or account identifier")
        try:
            hostname = value.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid internationalized domain name") from exc
        if len(hostname) > 253 or not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
            hostname,
        ):
            raise ValueError("Invalid hostname")
        return hostname


class IntakeRecord(StrictModel):
    source_id: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    source_record_id: Annotated[str, StringConstraints(min_length=1, max_length=160)]
    record_type: Literal["social_engineering", "indicator_reputation", "fraud_incident"]
    label: Literal["legitimate", "suspicious", "unknown"]
    evidence_status: Literal["synthetic", "reported_unverified", "corroborated", "officially_confirmed"]
    confidence: float = Field(ge=0, le=1)
    confidence_basis: Literal[
        "synthetic_test_value", "source_label", "cross_source_corroboration", "official_record"
    ]
    taxonomy_tags: list[Literal[
        "authority_impersonation", "urgency_or_threat", "credential_or_otp_request",
        "payment_redirection", "remote_access_or_app_install", "unexpected_contact",
        "legitimate_security_notice", "no_social_engineering_signal",
    ]] = Field(default_factory=list, max_length=8)
    indicators: list[Indicator] = Field(default_factory=list, max_length=50)
    country_code: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None
    aggregate_case_count: int | None = Field(default=None, ge=1)
    observed_at: AwareDatetime | None = None
    published_at: AwareDatetime | None = None

    @field_validator("indicators")
    @classmethod
    def unique_indicators(cls, indicators):
        if len(set((item.kind, item.value) for item in indicators)) != len(indicators):
            raise ValueError("Duplicate indicators are not accepted")
        return indicators


class Provenance(StrictModel):
    source_id: str
    publisher: str
    source_record_id: str
    dataset_version: str
    collected_at: AwareDatetime
    published_at: AwareDatetime | None = None
    source_updated_at: AwareDatetime | None = None


class IntelligenceRecord(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    record_key: str
    record_type: Literal["social_engineering", "indicator_reputation", "fraud_incident"]
    label: Literal["legitimate", "suspicious", "unknown"]
    evidence_status: Literal["synthetic", "reported_unverified", "corroborated", "officially_confirmed"]
    confidence: float = Field(ge=0, le=1)
    confidence_basis: str
    taxonomy_tags: list[str]
    indicators: list[Indicator]
    country_code: str | None = None
    aggregate_case_count: int | None = None
    observed_at: AwareDatetime | None = None
    published_at: AwareDatetime | None = None
    ingested_at: AwareDatetime
    provenance: list[Provenance] = Field(min_length=1)
