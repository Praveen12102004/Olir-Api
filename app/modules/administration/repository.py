"""Typed SQLAlchemy repository for administration controls, features, and revenue entries."""

import uuid

from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.administration.models import (
    PlatformControl,
    PlatformFeature,
    RevenueEntry,
)
from app.shared.utilities.datetime_utils import utc_now


class AdministrationRepository:
    """Data access layer strictly scoped to app.platform_controls/features/revenue_entries."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_or_init_global_controls(self) -> PlatformControl:
        existing: PlatformControl | None = await self._session.scalar(
            select(PlatformControl).where(PlatformControl.control_key == "global")
        )
        if existing is not None:
            return existing

        stmt = (
            pg_insert(PlatformControl)
            .values(control_key="global")
            .on_conflict_do_nothing(index_elements=[PlatformControl.control_key])
        )
        await self._session.execute(stmt)
        created: PlatformControl = await self._session.scalar(
            select(PlatformControl).where(PlatformControl.control_key == "global")
        )  # type: ignore[assignment]
        return created

    async def get_global_controls_readonly(self) -> PlatformControl | None:
        row: PlatformControl | None = await self._session.scalar(
            select(PlatformControl).where(PlatformControl.control_key == "global")
        )
        return row

    async def list_features(self, *, only_public_visible: bool = False) -> list[PlatformFeature]:
        stmt = select(PlatformFeature)
        if only_public_visible:
            stmt = stmt.where(
                PlatformFeature.is_public.is_(True),
                PlatformFeature.status != "disabled",
            )
        stmt = stmt.order_by(PlatformFeature.sort_order.asc(), PlatformFeature.created_at.desc())
        res = await self._session.scalars(stmt)
        return list(res.all())

    async def get_feature(self, feature_id: uuid.UUID) -> PlatformFeature | None:
        row: PlatformFeature | None = await self._session.scalar(
            select(PlatformFeature).where(PlatformFeature.id == feature_id)
        )
        return row

    async def get_feature_by_key(self, feature_key: str) -> PlatformFeature | None:
        row: PlatformFeature | None = await self._session.scalar(
            select(PlatformFeature).where(PlatformFeature.feature_key == feature_key)
        )
        return row

    async def create_feature(
        self,
        *,
        feature_key: str,
        label: str,
        description: str,
        category: str,
        icon: str,
        icon_bg: str,
        route_path: str,
        execution_mode: str,
        status: str,
        is_new: bool,
        is_public: bool,
        sort_order: int,
    ) -> PlatformFeature:
        row = PlatformFeature(
            feature_key=feature_key,
            label=label,
            description=description,
            category=category,
            icon=icon,
            icon_bg=icon_bg,
            route_path=route_path,
            execution_mode=execution_mode,
            status=status,
            is_new=is_new,
            is_public=is_public,
            sort_order=sort_order,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def delete_feature(self, feature: PlatformFeature) -> None:
        await self._session.delete(feature)
        await self._session.flush()

    async def list_revenue_entries(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[RevenueEntry]:
        res = await self._session.scalars(
            select(RevenueEntry)
            .order_by(RevenueEntry.recorded_at.desc(), RevenueEntry.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(res.all())

    async def get_revenue_entry(self, entry_id: uuid.UUID) -> RevenueEntry | None:
        row: RevenueEntry | None = await self._session.scalar(
            select(RevenueEntry).where(RevenueEntry.id == entry_id)
        )
        return row

    async def create_revenue_entry(
        self,
        *,
        title: str,
        source_type: str,
        counterparty: str | None,
        amount_cents: int,
        currency: str,
        billing_cycle: str,
        status: str,
        reference_code: str | None,
        notes: str | None,
    ) -> RevenueEntry:
        row = RevenueEntry(
            title=title,
            source_type=source_type,
            counterparty=counterparty,
            amount_cents=amount_cents,
            currency=currency,
            billing_cycle=billing_cycle,
            status=status,
            reference_code=reference_code,
            notes=notes,
            recorded_at=utc_now(),
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def delete_revenue_entry(self, row: RevenueEntry) -> None:
        await self._session.delete(row)
        await self._session.flush()

    async def get_revenue_aggregates(self) -> tuple[int, int, int]:
        stmt = select(
            func.coalesce(
                func.sum(
                    case(
                        (RevenueEntry.status == "received", RevenueEntry.amount_cents),
                        else_=0,
                    )
                ),
                0,
            ),
            func.coalesce(
                func.sum(
                    case(
                        (RevenueEntry.status == "pending", RevenueEntry.amount_cents),
                        else_=0,
                    )
                ),
                0,
            ),
            func.coalesce(
                func.sum(
                    case(
                        (
                            (RevenueEntry.status == "received")
                            & (RevenueEntry.billing_cycle == "monthly"),
                            RevenueEntry.amount_cents,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
        )
        row = (await self._session.execute(stmt)).one()
        return int(row[0] or 0), int(row[1] or 0), int(row[2] or 0)
