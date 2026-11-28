"""Business logic for approval-gated Partner API keys and cryptographic key verification."""

import hashlib
import hmac
import secrets
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ForbiddenError, NotFoundError
from app.modules.api_keys.models import PartnerApiKey
from app.modules.api_keys.repository import PartnerApiKeyRepository
from app.modules.api_keys.schemas import (
    AdminPartnerApiKeyListResponse,
    ApprovePartnerApiKeyPayload,
    PartnerApiKeyIssuedResponse,
    PartnerApiKeyRequestPayload,
    PartnerApiKeySummaryResponse,
)
from app.modules.audit.constants import (
    AUDIT_ACTION_PARTNER_KEY_APPROVED,
    AUDIT_ACTION_PARTNER_KEY_REQUESTED,
    AUDIT_ACTION_PARTNER_KEY_REVOKED,
)
from app.modules.audit.service import AuditService
from app.shared.utilities.datetime_utils import utc_now

_PLAN_DEFAULTS: dict[str, tuple[int, int]] = {
    "sandbox_free": (0, 30),
    "growth_metered": (4900, 180),
    "enterprise_unlimited": (24900, 1200),
}


def _hash_api_key(plaintext: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), plaintext.encode("utf-8"), hashlib.sha256).hexdigest()


class PartnerApiKeyService:
    """Manages B2B Partner API requests, admin-only approvals, and API-key verification."""

    def __init__(self) -> None:
        self._audit = AuditService()

    async def request_key(
        self,
        session: AsyncSession,
        *,
        payload: PartnerApiKeyRequestPayload,
        ip_address: str | None = None,
    ) -> PartnerApiKeySummaryResponse:
        repo = PartnerApiKeyRepository(session)
        default_price, default_rpm = _PLAN_DEFAULTS.get(payload.plan_tier, (0, 60))
        placeholder_hash = hashlib.sha256(f"pending:{uuid.uuid4()}".encode()).hexdigest()
        row = await repo.create_request(
            company_name=payload.company_name.strip(),
            contact_email=payload.contact_email,
            use_case=payload.use_case.strip() if payload.use_case else None,
            plan_tier=payload.plan_tier,
            placeholder_hash=placeholder_hash,
            monthly_price_cents=default_price,
            rate_limit_per_minute=default_rpm,
        )
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_PARTNER_KEY_REQUESTED,
            resource_type="partner_api_key",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"plan_tier": payload.plan_tier},
        )
        await session.commit()
        await session.refresh(row)
        return PartnerApiKeySummaryResponse.model_validate(row)

    async def list_admin(self, session: AsyncSession) -> AdminPartnerApiKeyListResponse:
        rows = await PartnerApiKeyRepository(session).list_all()
        items = [PartnerApiKeySummaryResponse.model_validate(r) for r in rows]
        pending_count = sum(1 for r in rows if r.approval_status == "pending")
        approved_count = sum(1 for r in rows if r.approval_status == "approved")
        total_requests = sum(r.requests_count for r in rows)
        monthly_committed = sum(
            r.monthly_price_cents for r in rows if r.approval_status == "approved"
        )
        return AdminPartnerApiKeyListResponse(
            items=items,
            total=len(items),
            pending_count=pending_count,
            approved_count=approved_count,
            total_requests=total_requests,
            monthly_committed_cents=monthly_committed,
        )

    async def approve_and_issue_key(
        self,
        session: AsyncSession,
        *,
        key_id: uuid.UUID,
        payload: ApprovePartnerApiKeyPayload | None,
        hmac_secret: str,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> PartnerApiKeyIssuedResponse:
        repo = PartnerApiKeyRepository(session)
        row = await repo.get_by_id(key_id)
        if row is None:
            raise NotFoundError("Partner API key request not found.", code="PARTNER_KEY_NOT_FOUND")

        raw_key = f"pdfolir_live_{secrets.token_hex(20)}"
        row.key_prefix = raw_key[:18]
        row.key_hash = _hash_api_key(raw_key, hmac_secret)
        row.approval_status = "approved"
        row.approved_at = utc_now()
        if payload and payload.monthly_price_cents is not None:
            row.monthly_price_cents = payload.monthly_price_cents
        if payload and payload.rate_limit_per_minute is not None:
            row.rate_limit_per_minute = payload.rate_limit_per_minute

        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_PARTNER_KEY_APPROVED,
            resource_type="partner_api_key",
            actor_user_id=admin_user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={
                "plan_tier": row.plan_tier,
                "monthly_price_cents": row.monthly_price_cents,
            },
        )
        await session.commit()
        await session.refresh(row)
        return PartnerApiKeyIssuedResponse(
            key=PartnerApiKeySummaryResponse.model_validate(row),
            plaintext_api_key=raw_key,
        )

    async def revoke_key(
        self,
        session: AsyncSession,
        *,
        key_id: uuid.UUID,
        admin_user_id: uuid.UUID,
        status_target: str = "revoked",
        ip_address: str | None = None,
    ) -> PartnerApiKeySummaryResponse:
        repo = PartnerApiKeyRepository(session)
        row = await repo.get_by_id(key_id)
        if row is None:
            raise NotFoundError("Partner API key not found.", code="PARTNER_KEY_NOT_FOUND")
        row.approval_status = status_target
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_PARTNER_KEY_REVOKED,
            resource_type="partner_api_key",
            actor_user_id=admin_user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"approval_status": status_target},
        )
        await session.commit()
        await session.refresh(row)
        return PartnerApiKeySummaryResponse.model_validate(row)

    async def authenticate_and_meter(
        self,
        session: AsyncSession,
        *,
        raw_api_key: str,
        hmac_secret: str,
    ) -> PartnerApiKey:
        key_hash = _hash_api_key(raw_api_key.strip(), hmac_secret)
        repo = PartnerApiKeyRepository(session)
        row = await repo.get_approved_by_hash(key_hash)
        if row is None:
            raise ForbiddenError(
                "Invalid, pending, or revoked Partner API key.",
                code="PARTNER_KEY_NOT_APPROVED",
            )
        row.requests_count += 1
        row.last_used_at = utc_now()
        await session.commit()
        return row
