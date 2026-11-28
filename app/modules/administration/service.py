"""Service layer for admin overview telemetry, controls, features, revenue, and user governance."""

import uuid

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError
from app.modules.administration.models import PlatformControl
from app.modules.administration.repository import AdministrationRepository
from app.modules.administration.schemas import (
    AdminPlatformOverviewResponse,
    AdminRevenueOverviewResponse,
    AdminToolUsageStat,
    AdminUserControlItem,
    AdminUserListResponse,
    CreatePlatformFeatureRequest,
    CreateRevenueEntryRequest,
    PlatformControlResponse,
    PlatformFeatureResponse,
    PublicPlatformConfigResponse,
    RevenueEntryResponse,
    UpdateAdminUserControlRequest,
    UpdatePlatformControlRequest,
    UpdatePlatformFeatureRequest,
    UpdateRevenueEntryRequest,
)
from app.modules.audit.constants import (
    AUDIT_ACTION_ADMIN_CONTROLS_UPDATED,
    AUDIT_ACTION_ADMIN_FEATURE_UPDATED,
    AUDIT_ACTION_ADMIN_REVENUE_UPDATED,
)
from app.modules.audit.service import AuditService
from app.modules.users.service import UserService

_ALLOWED_CONTROL_COLUMNS = frozenset(
    {
        "maintenance_mode",
        "public_uploads_enabled",
        "public_reviews_enabled",
        "public_leads_enabled",
        "zero_knowledge_shares_enabled",
        "ads_global_enabled",
        "ad_slot_starting_enabled",
        "ad_slot_processing_enabled",
        "ad_slot_download_enabled",
    }
)


class AdministrationService:
    """Computes operational metrics and manages admin platform controls without exposing doc PII."""

    def __init__(self) -> None:
        self._audit = AuditService()

    @staticmethod
    async def is_control_enabled(session: AsyncSession, control_column: str) -> bool:
        """Check whether a boolean control flag is enabled (defaults True if uninitialized)."""
        if control_column not in _ALLOWED_CONTROL_COLUMNS:
            return True
        col = getattr(PlatformControl, control_column)
        stmt = select(col).where(PlatformControl.control_key == "global").limit(1)
        val = (await session.execute(stmt)).scalar_one_or_none()
        return True if val is None else bool(val)

    async def get_public_config(self, session: AsyncSession) -> PublicPlatformConfigResponse:
        repo = AdministrationRepository(session)
        controls = await repo.get_global_controls_readonly()
        features = await repo.list_features(only_public_visible=True)
        return PublicPlatformConfigResponse(
            maintenance_mode=controls.maintenance_mode if controls else False,
            maintenance_message=controls.maintenance_message if controls else None,
            public_uploads_enabled=controls.public_uploads_enabled if controls else True,
            public_reviews_enabled=controls.public_reviews_enabled if controls else True,
            public_leads_enabled=controls.public_leads_enabled if controls else True,
            zero_knowledge_shares_enabled=(
                controls.zero_knowledge_shares_enabled if controls else True
            ),
            ads_global_enabled=controls.ads_global_enabled if controls else True,
            ad_slot_starting_enabled=controls.ad_slot_starting_enabled if controls else True,
            ad_slot_processing_enabled=controls.ad_slot_processing_enabled if controls else True,
            ad_slot_download_enabled=controls.ad_slot_download_enabled if controls else True,
            ad_rotation_interval_seconds=(controls.ad_rotation_interval_seconds if controls else 8),
            features=[PlatformFeatureResponse.model_validate(f) for f in features],
        )

    async def get_overview(self, session: AsyncSession) -> AdminPlatformOverviewResponse:
        counts_stmt = text(
            """
            SELECT
                (SELECT count(*) FROM app.users WHERE deleted_at IS NULL) AS total_users,
                (SELECT count(*) FROM app.organisations WHERE deleted_at IS NULL) AS total_orgs,
                (SELECT count(*) FROM app.documents WHERE deleted_at IS NULL) AS total_docs,
                (SELECT count(*) FROM app.processing_jobs) AS total_jobs,
                (SELECT count(*) FROM app.processing_jobs WHERE status = 'completed') AS done_jobs,
                (SELECT count(*) FROM app.processing_jobs WHERE status = 'failed') AS failed_jobs,
                (
                    SELECT count(*) FROM app.reviews WHERE moderation_status = 'published'
                ) AS pub_reviews,
                (SELECT count(*) FROM app.ad_campaigns WHERE status = 'active') AS active_campaigns,
                (SELECT count(*) FROM app.ad_impressions) AS total_impressions,
                (SELECT count(*) FROM app.ad_clicks) AS total_clicks,
                (SELECT count(*) FROM app.lead_inquiries) AS total_leads,
                (SELECT count(*) FROM app.lead_inquiries WHERE status = 'new') AS new_leads,
                (
                    SELECT count(*) FROM app.lead_inquiries WHERE status = 'qualified'
                ) AS qualified_leads,
                (
                    SELECT COALESCE(sum(estimated_deal_cents), 0)
                    FROM app.lead_inquiries
                    WHERE status <> 'archived'
                ) AS leads_pipeline_cents,
                (
                    SELECT COALESCE(sum(amount_cents), 0)
                    FROM app.revenue_entries
                    WHERE status = 'received'
                ) AS direct_revenue_cents,
                (
                    SELECT COALESCE(sum(amount_cents), 0)
                    FROM app.revenue_entries
                    WHERE status = 'pending'
                ) AS pending_revenue_cents,
                (
                    SELECT COALESCE(sum(
                        CASE
                            WHEN c.budget_cents IS NOT NULL THEN LEAST(
                                c.budget_cents,
                                (ROUND(COALESCE(imp.cnt, 0) * c.cpm_cents / 1000.0)
                                 + COALESCE(clk.cnt, 0) * c.cpc_cents
                                 + c.flat_fee_cents)
                            )
                            ELSE (ROUND(COALESCE(imp.cnt, 0) * c.cpm_cents / 1000.0)
                                  + COALESCE(clk.cnt, 0) * c.cpc_cents
                                  + c.flat_fee_cents)
                        END
                    ), 0)
                    FROM app.ad_campaigns c
                    LEFT JOIN (
                        SELECT campaign_id, count(*) AS cnt
                        FROM app.ad_impressions
                        GROUP BY campaign_id
                    ) imp ON imp.campaign_id = c.id
                    LEFT JOIN (
                        SELECT campaign_id, count(*) AS cnt
                        FROM app.ad_clicks
                        GROUP BY campaign_id
                    ) clk ON clk.campaign_id = c.id
                ) AS ad_estimated_revenue_cents,
                (
                    SELECT count(*)
                    FROM app.platform_features
                    WHERE status IN ('live', 'beta')
                ) AS active_custom_features,
                (
                    SELECT count(*)
                    FROM app.ad_campaigns
                    WHERE approval_status = 'pending'
                ) AS pending_ad_approvals,
                (
                    SELECT count(*)
                    FROM app.partner_api_keys
                    WHERE approval_status = 'pending'
                ) AS pending_api_key_approvals
            """
        )
        row = (await session.execute(counts_stmt)).one()

        top_tools_stmt = text(
            """
            SELECT tool_key, count(*) AS cnt
            FROM app.processing_jobs
            GROUP BY tool_key
            ORDER BY cnt DESC
            LIMIT 10
            """
        )
        tool_rows = (await session.execute(top_tools_stmt)).all()

        controls = await AdministrationRepository(session).get_global_controls_readonly()
        direct_rev = int(row[14] or 0)
        pending_rev = int(row[15] or 0)
        ad_est_rev = int(row[16] or 0)

        return AdminPlatformOverviewResponse(
            total_users=int(row[0] or 0),
            total_organisations=int(row[1] or 0),
            total_documents=int(row[2] or 0),
            total_jobs=int(row[3] or 0),
            completed_jobs=int(row[4] or 0),
            failed_jobs=int(row[5] or 0),
            published_reviews=int(row[6] or 0),
            active_ad_campaigns=int(row[7] or 0),
            total_ad_impressions=int(row[8] or 0),
            total_ad_clicks=int(row[9] or 0),
            total_leads=int(row[10] or 0),
            new_leads=int(row[11] or 0),
            qualified_leads=int(row[12] or 0),
            leads_pipeline_cents=int(row[13] or 0),
            direct_revenue_cents=direct_rev,
            pending_revenue_cents=pending_rev,
            ad_estimated_revenue_cents=ad_est_rev,
            total_revenue_cents=direct_rev + ad_est_rev,
            active_custom_features=int(row[17] or 0),
            pending_ad_approvals=int(row[18] or 0),
            pending_api_key_approvals=int(row[19] or 0),
            maintenance_mode=controls.maintenance_mode if controls else False,
            ads_global_enabled=controls.ads_global_enabled if controls else True,
            top_tools=[
                AdminToolUsageStat(tool_key=str(r[0]), job_count=int(r[1])) for r in tool_rows
            ],
        )

    async def get_controls(self, session: AsyncSession) -> PlatformControlResponse:
        repo = AdministrationRepository(session)
        row = await repo.get_or_init_global_controls()
        await session.commit()
        await session.refresh(row)
        return PlatformControlResponse.model_validate(row)

    async def update_controls(
        self,
        session: AsyncSession,
        *,
        payload: UpdatePlatformControlRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> PlatformControlResponse:
        repo = AdministrationRepository(session)
        row = await repo.get_or_init_global_controls()
        updates = payload.model_dump(exclude_unset=True)
        for field_name, val in updates.items():
            setattr(row, field_name, val.strip() if isinstance(val, str) else val)

        await self._audit.record_event(
            session,
            actor_user_id=admin_user_id,
            action=AUDIT_ACTION_ADMIN_CONTROLS_UPDATED,
            resource_type="platform_controls",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"updated_keys": sorted(updates.keys())},
        )
        await session.commit()
        await session.refresh(row)
        return PlatformControlResponse.model_validate(row)

    async def list_features(self, session: AsyncSession) -> list[PlatformFeatureResponse]:
        rows = await AdministrationRepository(session).list_features(only_public_visible=False)
        return [PlatformFeatureResponse.model_validate(r) for r in rows]

    async def create_feature(
        self,
        session: AsyncSession,
        *,
        payload: CreatePlatformFeatureRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> PlatformFeatureResponse:
        repo = AdministrationRepository(session)
        existing = await repo.get_feature_by_key(payload.feature_key)
        if existing is not None:
            raise ConflictError(
                f"Feature '{payload.feature_key}' already exists.",
                code="FEATURE_KEY_EXISTS",
            )
        row = await repo.create_feature(
            feature_key=payload.feature_key,
            label=payload.label.strip(),
            description=payload.description.strip(),
            category=payload.category,
            icon=payload.icon.strip(),
            icon_bg=payload.icon_bg,
            route_path=payload.route_path,
            execution_mode=payload.execution_mode,
            status=payload.status,
            is_new=payload.is_new,
            is_public=payload.is_public,
            sort_order=payload.sort_order,
        )
        await self._audit.record_event(
            session,
            actor_user_id=admin_user_id,
            action=AUDIT_ACTION_ADMIN_FEATURE_UPDATED,
            resource_type="platform_feature",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"op": "created", "feature_key": row.feature_key, "status": row.status},
        )
        await session.commit()
        await session.refresh(row)
        return PlatformFeatureResponse.model_validate(row)

    async def update_feature(
        self,
        session: AsyncSession,
        *,
        feature_id: uuid.UUID,
        payload: UpdatePlatformFeatureRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> PlatformFeatureResponse:
        repo = AdministrationRepository(session)
        row = await repo.get_feature(feature_id)
        if row is None:
            raise NotFoundError("Platform feature not found.", code="FEATURE_NOT_FOUND")
        updates = payload.model_dump(exclude_unset=True)
        for field_name, val in updates.items():
            setattr(row, field_name, val.strip() if isinstance(val, str) else val)

        await self._audit.record_event(
            session,
            actor_user_id=admin_user_id,
            action=AUDIT_ACTION_ADMIN_FEATURE_UPDATED,
            resource_type="platform_feature",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"op": "updated", "feature_key": row.feature_key, "status": row.status},
        )
        await session.commit()
        await session.refresh(row)
        return PlatformFeatureResponse.model_validate(row)

    async def delete_feature(
        self,
        session: AsyncSession,
        *,
        feature_id: uuid.UUID,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> None:
        repo = AdministrationRepository(session)
        row = await repo.get_feature(feature_id)
        if row is None:
            raise NotFoundError("Platform feature not found.", code="FEATURE_NOT_FOUND")
        await self._audit.record_event(
            session,
            actor_user_id=admin_user_id,
            action=AUDIT_ACTION_ADMIN_FEATURE_UPDATED,
            resource_type="platform_feature",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"op": "deleted", "feature_key": row.feature_key},
        )
        await repo.delete_feature(row)
        await session.commit()

    async def get_revenue_overview(self, session: AsyncSession) -> AdminRevenueOverviewResponse:
        repo = AdministrationRepository(session)
        entries = await repo.list_revenue_entries(limit=100, offset=0)
        direct_received, direct_pending, monthly_rec = await repo.get_revenue_aggregates()
        ad_est_row = (
            await session.execute(
                text(
                    """
                    SELECT COALESCE(sum(
                        CASE
                            WHEN c.budget_cents IS NOT NULL THEN LEAST(
                                c.budget_cents,
                                (ROUND(COALESCE(imp.cnt, 0) * c.cpm_cents / 1000.0)
                                 + COALESCE(clk.cnt, 0) * c.cpc_cents
                                 + c.flat_fee_cents)
                            )
                            ELSE (ROUND(COALESCE(imp.cnt, 0) * c.cpm_cents / 1000.0)
                                  + COALESCE(clk.cnt, 0) * c.cpc_cents
                                  + c.flat_fee_cents)
                        END
                    ), 0)
                    FROM app.ad_campaigns c
                    LEFT JOIN (
                        SELECT campaign_id, count(*) AS cnt
                        FROM app.ad_impressions
                        GROUP BY campaign_id
                    ) imp ON imp.campaign_id = c.id
                    LEFT JOIN (
                        SELECT campaign_id, count(*) AS cnt
                        FROM app.ad_clicks
                        GROUP BY campaign_id
                    ) clk ON clk.campaign_id = c.id
                    """
                )
            )
        ).scalar_one()
        ad_estimated = int(ad_est_row or 0)
        return AdminRevenueOverviewResponse(
            total_revenue_cents=direct_received + ad_estimated,
            direct_received_cents=direct_received,
            direct_pending_cents=direct_pending,
            ad_estimated_cents=ad_estimated,
            monthly_recurring_cents=monthly_rec,
            items=[RevenueEntryResponse.model_validate(e) for e in entries],
        )

    async def create_revenue_entry(
        self,
        session: AsyncSession,
        *,
        payload: CreateRevenueEntryRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> RevenueEntryResponse:
        repo = AdministrationRepository(session)
        row = await repo.create_revenue_entry(
            title=payload.title.strip(),
            source_type=payload.source_type,
            counterparty=payload.counterparty.strip() if payload.counterparty else None,
            amount_cents=payload.amount_cents,
            currency=payload.currency.strip().upper(),
            billing_cycle=payload.billing_cycle,
            status=payload.status,
            reference_code=payload.reference_code.strip() if payload.reference_code else None,
            notes=payload.notes.strip() if payload.notes else None,
        )
        await self._audit.record_event(
            session,
            actor_user_id=admin_user_id,
            action=AUDIT_ACTION_ADMIN_REVENUE_UPDATED,
            resource_type="revenue_entry",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"op": "created", "amount_cents": row.amount_cents, "status": row.status},
        )
        await session.commit()
        await session.refresh(row)
        return RevenueEntryResponse.model_validate(row)

    async def update_revenue_entry(
        self,
        session: AsyncSession,
        *,
        entry_id: uuid.UUID,
        payload: UpdateRevenueEntryRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> RevenueEntryResponse:
        repo = AdministrationRepository(session)
        row = await repo.get_revenue_entry(entry_id)
        if row is None:
            raise NotFoundError("Revenue entry not found.", code="REVENUE_ENTRY_NOT_FOUND")
        if payload.status is not None:
            row.status = payload.status
        if payload.amount_cents is not None:
            row.amount_cents = payload.amount_cents
        if payload.notes is not None:
            row.notes = payload.notes.strip() or None
        await self._audit.record_event(
            session,
            actor_user_id=admin_user_id,
            action=AUDIT_ACTION_ADMIN_REVENUE_UPDATED,
            resource_type="revenue_entry",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"op": "updated", "status": row.status, "amount_cents": row.amount_cents},
        )
        await session.commit()
        await session.refresh(row)
        return RevenueEntryResponse.model_validate(row)

    async def delete_revenue_entry(
        self,
        session: AsyncSession,
        *,
        entry_id: uuid.UUID,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> None:
        repo = AdministrationRepository(session)
        row = await repo.get_revenue_entry(entry_id)
        if row is None:
            raise NotFoundError("Revenue entry not found.", code="REVENUE_ENTRY_NOT_FOUND")
        await self._audit.record_event(
            session,
            actor_user_id=admin_user_id,
            action=AUDIT_ACTION_ADMIN_REVENUE_UPDATED,
            resource_type="revenue_entry",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"op": "deleted", "title": row.title},
        )
        await repo.delete_revenue_entry(row)
        await session.commit()

    async def list_users(
        self,
        session: AsyncSession,
        *,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AdminUserListResponse:
        items, total = await UserService().list_users_for_admin(
            session,
            search=search,
            limit=limit,
            offset=offset,
        )
        return AdminUserListResponse(
            items=[AdminUserControlItem.model_validate(u) for u in items],
            total=total,
        )

    async def update_user_control(
        self,
        session: AsyncSession,
        *,
        actor_user_id: uuid.UUID,
        target_user_id: uuid.UUID,
        payload: UpdateAdminUserControlRequest,
        ip_address: str | None = None,
    ) -> AdminUserControlItem:
        updated = await UserService().update_user_admin_controls(
            session,
            actor_user_id=actor_user_id,
            target_user_id=target_user_id,
            status=payload.status,
            platform_role=payload.platform_role,
            ip_address=ip_address,
        )
        return AdminUserControlItem.model_validate(updated)
