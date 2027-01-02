"""Interface-only phone-verification contract.

There is intentionally no persistence mapping: the current schema has no consumer
account table and no approved encryption/retention contract for verification PII.
No provider implementation or consent grant is supplied by this module.
"""

from dataclasses import asdict, dataclass
from datetime import date
import os
from typing import Any, Callable, Optional


def calculate_age(birth_date: str, *, as_of: Optional[date] = None) -> int:
    """Calculate completed international age; `as_of` keeps tests deterministic."""
    if not isinstance(birth_date, str):
        raise ValueError("invalid_birth_date")
    try:
        parsed = date.fromisoformat(birth_date)
    except ValueError as exc:
        raise ValueError("invalid_birth_date") from exc
    if parsed.isoformat() != birth_date:
        raise ValueError("invalid_birth_date")
    reference = as_of or date.today()
    if parsed > reference:
        raise ValueError("birth_date_in_future")
    return reference.year - parsed.year - ((reference.month, reference.day) < (parsed.month, parsed.day))


@dataclass(frozen=True)
class ConsentStatus:
    status: str = "UNKNOWN"
    consented_at: Optional[str] = None
    version: Optional[str] = None


@dataclass(frozen=True)
class PhoneVerificationRecord:
    name: Optional[str] = None
    phone_number: Optional[str] = None
    birth_date: Optional[str] = None
    age: Optional[int] = None
    gender: Optional[str] = None
    ci_hash: Optional[str] = None
    provider: Optional[str] = None
    verified_at: Optional[str] = None
    status: str = "UNVERIFIED"
    location_consent: ConsentStatus = ConsentStatus()
    personal_data_consent: ConsentStatus = ConsentStatus()

    def to_contract(self) -> dict[str, Any]:
        """Return the logical DTO only; this does not persist or retain any values."""
        payload = asdict(self)
        payload["phoneNumber"] = payload.pop("phone_number")
        payload["birthDate"] = payload.pop("birth_date")
        payload["ciHash"] = payload.pop("ci_hash")
        payload["verifiedAt"] = payload.pop("verified_at")
        payload["locationConsent"] = {
            "status": payload.pop("location_consent")["status"],
            "consentedAt": self.location_consent.consented_at,
            "version": self.location_consent.version,
        }
        payload["personalDataConsent"] = {
            "status": payload.pop("personal_data_consent")["status"],
            "consentedAt": self.personal_data_consent.consented_at,
            "version": self.personal_data_consent.version,
        }
        return payload


class PhoneVerificationAdapter:
    """Small injection point for a future provider integration; no provider is bundled."""

    def __init__(self, provider_call: Optional[Callable[[dict[str, Any]], Any]] = None):
        self._provider_call = provider_call

    @staticmethod
    def provider_calls_allowed() -> bool:
        return (
            os.getenv("APP_ENV") == "production"
            and os.getenv("PHONE_VERIFICATION_ENABLED", "").lower() == "true"
            and bool(os.getenv("PHONE_VERIFICATION_PROVIDER", "").strip())
        )

    @staticmethod
    def empty_contract() -> dict[str, Any]:
        return PhoneVerificationRecord().to_contract()

    def verify(self, request: dict[str, Any]) -> Any:
        if not self.provider_calls_allowed() or self._provider_call is None:
            raise RuntimeError("phone verification provider unavailable")
        if not isinstance(request, dict):
            raise ValueError("location_and_personal_data_consent_required")
        for field in ("locationConsent", "personalDataConsent"):
            consent = request.get(field)
            if (not isinstance(consent, dict) or consent.get("status") != "GRANTED"
                    or not isinstance(consent.get("consentedAt"), str) or not consent["consentedAt"].strip()
                    or not isinstance(consent.get("version"), str) or not consent["version"].strip()):
                raise ValueError("location_and_personal_data_consent_required")
        result = self._provider_call(request)
        if isinstance(result, dict) and isinstance(result.get("birthDate"), str):
            result = dict(result)
            result["age"] = calculate_age(result["birthDate"])
        return result
