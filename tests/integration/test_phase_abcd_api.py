"""End-to-end API, DB, RBAC, workflow pipeline, review, and ad-isolation tests on PDF_test."""

import io
import json
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pypdf
import pytest
from app.core.config import Settings
from app.core.constants import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from app.core.security import hash_password
from app.main import create_app
from app.modules.auth.models import UserCredential
from app.modules.organisations.service import OrganisationService
from app.modules.users.models import User, UserPreference
from fastapi import FastAPI
from pydantic import AnyHttpUrl, SecretStr
from reportlab.pdfgen import canvas
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

pytestmark = [pytest.mark.database, pytest.mark.integration, pytest.mark.security]


def _make_sample_pdf(text_lines: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.setFont("Helvetica", 12)
    for idx, line in enumerate(text_lines):
        c.drawString(48, 740 - idx * 20, line)
    c.showPage()
    c.save()
    return buf.getvalue()


@pytest.fixture
async def phase_api(
    migrated_test_db: tuple[str, str],
    tmp_path: Path,
) -> AsyncIterator[tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession]]]:
    app_url, _mig_url = migrated_test_db
    settings = Settings(
        environment="testing",
        log_level="WARNING",
        log_json=False,
        database_url=app_url,
        test_database_url=app_url,
        session_hmac_secret=SecretStr("integration-test-session-secret-32-bytes-min"),
        csrf_hmac_secret=SecretStr("integration-test-csrf-secret-32-bytes-minimum"),
        oauth_tx_signing_secret=SecretStr("integration-test-oauth-tx-secret-32-bytes"),
        password_pepper=SecretStr("integration-test-password-pepper-32-bytes-min"),
        google_client_id="integration-client-id.apps.googleusercontent.com",
        google_client_secret=SecretStr("integration-client-secret"),
        google_redirect_uri=AnyHttpUrl("http://127.0.0.1:8000/api/v1/auth/google/callback"),
        frontend_app_url=AnyHttpUrl("http://localhost:5173"),
        allowed_origins=["http://localhost:5173"],
        cookie_secure=False,
        local_storage_root=str(tmp_path / "storage"),
        max_upload_bytes=10 * 1024 * 1024,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield app, client, app.state.db_manager.session_factory


async def _provision_and_login(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    app: FastAPI,
    *,
    username: str,
    email: str,
    display_name: str,
    platform_role: str = "user",
) -> tuple[uuid.UUID, str]:
    pepper = app.state.settings.password_pepper.get_secret_value()
    pw_hash = hash_password("TestPass!2026", pepper=pepper, iterations=100_000)

    async with session_factory() as session, session.begin():
        user = User(
            email=email,
            email_normalized=email.lower(),
            display_name=display_name,
            platform_role=platform_role,
            email_verified=True,
        )
        session.add(user)
        await session.flush()
        session.add(UserPreference(user_id=user.id, preferences={}))
        session.add(
            UserCredential(
                user_id=user.id,
                username=username,
                username_normalized=username.lower(),
                password_hash=pw_hash,
            )
        )
        org = await OrganisationService().create_personal_organisation(
            session,
            user_id=user.id,
            display_name=display_name,
        )
        org_id = org.id

    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "TestPass!2026"},
    )
    assert login_res.status_code == 200, login_res.text
    csrf = client.cookies.get(CSRF_COOKIE_NAME) or ""
    assert csrf
    return org_id, csrf


async def test_public_stateless_worker_tools_and_ssrf_blocks(
    phase_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession]],
) -> None:
    _app, client, _sf = phase_api
    sample_pdf = _make_sample_pdf(
        [
            "PDFOLIR Public Enterprise Invoice",
            "Sensitive Token: SECRET-9988",
            "Contact: billing@pdfolir.example Total: $1250.00",
        ]
    )

    # 1. Protect -> Unlock roundtrip via isolated child worker subprocess
    prot_res = await client.post(
        "/api/v1/pdf/public/execute",
        data={
            "operation": "protect_pdf",
            "params_json": json.dumps({"user_password": "Partner2026"}),
        },
        files=[("files", ("invoice.pdf", sample_pdf, "application/pdf"))],
    )
    assert prot_res.status_code == 200, prot_res.text
    protected_bytes = prot_res.content
    assert pypdf.PdfReader(io.BytesIO(protected_bytes)).is_encrypted is True

    unlock_res = await client.post(
        "/api/v1/pdf/public/execute",
        data={
            "operation": "unlock_pdf",
            "params_json": json.dumps({"password": "Partner2026"}),
        },
        files=[("files", ("protected.pdf", protected_bytes, "application/pdf"))],
    )
    assert unlock_res.status_code == 200, unlock_res.text
    unlocked_reader = pypdf.PdfReader(io.BytesIO(unlock_res.content))
    assert unlocked_reader.is_encrypted is False
    assert "PDFOLIR" in (unlocked_reader.pages[0].extract_text() or "")

    # 2. Redact -> verifies term is scrubbed permanently from content bytes
    redact_res = await client.post(
        "/api/v1/pdf/public/execute",
        data={
            "operation": "redact_pdf",
            "params_json": json.dumps({"terms": ["SECRET-9988"], "wipe_metadata": True}),
        },
        files=[("files", ("invoice.pdf", sample_pdf, "application/pdf"))],
    )
    assert redact_res.status_code == 200, redact_res.text
    assert b"SECRET-9988" not in redact_res.content

    # 3. PDF -> DOCX -> back to PDF conversion
    to_docx_res = await client.post(
        "/api/v1/pdf/public/execute",
        data={"operation": "pdf_to_docx", "params_json": "{}"},
        files=[("files", ("invoice.pdf", sample_pdf, "application/pdf"))],
    )
    assert to_docx_res.status_code == 200, to_docx_res.text
    back_pdf_res = await client.post(
        "/api/v1/pdf/public/execute",
        data={"operation": "office_to_pdf", "params_json": "{}"},
        files=[
            (
                "files",
                (
                    "converted.docx",
                    to_docx_res.content,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                ),
            )
        ],
    )
    assert back_pdf_res.status_code == 200, back_pdf_res.text
    assert back_pdf_res.content.startswith(b"%PDF-")

    # 4. SSRF protection rejects private/loopback/metadata targets on URL->PDF
    ssrf_res = await client.post(
        "/api/v1/pdf/public/execute",
        data={
            "operation": "url_to_pdf",
            "params_json": json.dumps({"url": "http://169.254.169.254/latest/meta-data/"}),
        },
    )
    assert ssrf_res.status_code == 400
    assert ssrf_res.json()["error"]["code"] == "SSRF_IP_BLOCKED"

    # 5. Analysis-only QA & intelligence return JSON metrics
    qa_res = await client.post(
        "/api/v1/pdf/public/execute",
        data={"operation": "inspect_pdf_health", "params_json": "{}"},
        files=[("files", ("invoice.pdf", sample_pdf, "application/pdf"))],
    )
    assert qa_res.status_code == 200
    assert 0 <= qa_res.json()["inspection"]["health_score"] <= 100


async def test_workspace_tools_workflows_and_admin_rbacs_with_ads_isolation(
    phase_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession]],
) -> None:
    app, client, sf = phase_api
    run_tag = uuid.uuid4().hex[:8]

    # 1. Standard user signs in, uploads PDF, runs tracked Compress, Compare, Sign & Workflow
    org_id, csrf = await _provision_and_login(
        client,
        sf,
        app,
        username=f"member_{run_tag}",
        email=f"member_{run_tag}@pdfolir.example",
        display_name="Member User",
        platform_role="user",
    )
    headers = {CSRF_HEADER_NAME: csrf}
    pdf_one = _make_sample_pdf(["Workspace Contract Draft One", "Confidential Value: $900"])
    pdf_two = _make_sample_pdf(["Workspace Contract Draft Two", "Confidential Value: $1400"])

    up1 = await client.post(
        "/api/v1/documents/upload",
        headers=headers,
        data={"organisation_id": str(org_id)},
        files={"file": ("draft1.pdf", pdf_one, "application/pdf")},
    )
    assert up1.status_code == 201, up1.text
    doc1_id = up1.json()["id"]

    up2 = await client.post(
        "/api/v1/documents/upload",
        headers=headers,
        data={"organisation_id": str(org_id)},
        files={"file": ("draft2.pdf", pdf_two, "application/pdf")},
    )
    assert up2.status_code == 201, up2.text
    doc2_id = up2.json()["id"]

    cmp_job = await client.post(
        "/api/v1/pdf/compare",
        headers=headers,
        json={
            "organisation_id": str(org_id),
            "left_document_id": doc1_id,
            "right_document_id": doc2_id,
        },
    )
    assert cmp_job.status_code == 201, cmp_job.text
    assert cmp_job.json()["status"] == "completed"
    assert cmp_job.json()["result_summary"]["details"]["total_changed_pages"] == 1

    # Reusable workflow template creation & sequential pipeline run
    wf_create = await client.post(
        "/api/v1/workflows",
        headers=headers,
        json={
            "organisation_id": str(org_id),
            "name": "Clean & Stamp Confidential",
            "description": "Sanitizes scripts, compresses, and stamps confidential watermark.",
            "steps": [
                {"operation": "sanitize_pdf", "parameters": {"strip_metadata": True}},
                {"operation": "watermark_pdf", "parameters": {"text_value": "INTERNAL"}},
                {"operation": "page_numbers", "parameters": {"position": "bottom-center"}},
            ],
        },
    )
    assert wf_create.status_code == 201, wf_create.text
    wf_id = wf_create.json()["id"]

    wf_run = await client.post(
        f"/api/v1/workflows/{wf_id}/run",
        headers=headers,
        json={"organisation_id": str(org_id), "document_id": doc1_id},
    )
    assert wf_run.status_code == 201, wf_run.text
    assert wf_run.json()["status"] == "completed"
    assert len(wf_run.json()["outputs"]) == 1

    # Standard user MUST be forbidden from Admin routes
    forbidden_admin = await client.get("/api/v1/admin/overview")
    assert forbidden_admin.status_code == 403
    assert forbidden_admin.json()["error"]["code"] == "ADMIN_ROLE_REQUIRED"

    # 2. Public Review Submit
    rev_res = await client.post(
        "/api/v1/reviews",
        json={
            "author_name": "Karthik R",
            "rating": 5,
            "tool_used": "Compare PDF",
            "comment": "Caught exact contract number changes immediately.",
        },
    )
    assert rev_res.status_code == 201, rev_res.text
    review_id = rev_res.json()["id"]

    rev_feed = await client.get("/api/v1/reviews")
    assert rev_feed.status_code == 200
    assert any(r["id"] == review_id for r in rev_feed.json()["items"])

    # 3. Platform Admin logs in, moderates review, and manages privacy-isolated Ads
    _admin_org, admin_csrf = await _provision_and_login(
        client,
        sf,
        app,
        username=f"praveen_admin_{run_tag}",
        email=f"praveen_admin_{run_tag}@pdfolir.example",
        display_name="Praveen Admin",
        platform_role="admin",
    )
    admin_headers = {CSRF_HEADER_NAME: admin_csrf}

    mod_res = await client.patch(
        f"/api/v1/admin/reviews/{review_id}",
        headers=admin_headers,
        json={"moderation_status": "hidden"},
    )
    assert mod_res.status_code == 200
    feed_after_hide = await client.get("/api/v1/reviews")
    assert all(r["id"] != review_id for r in feed_after_hide.json()["items"])

    # Admin creates Advertiser & Processing Sponsor Campaign
    adv_res = await client.post(
        "/api/v1/admin/ads/advertisers",
        headers=admin_headers,
        json={"name": "DevCloud Sponsor", "website_url": "https://example.org"},
    )
    assert adv_res.status_code == 201, adv_res.text
    advertiser_id = adv_res.json()["id"]

    camp_res = await client.post(
        "/api/v1/admin/ads/campaigns",
        headers=admin_headers,
        json={
            "advertiser_id": advertiser_id,
            "title": "Processing Banner Q4",
            "placement": "processing",
            "priority": 5,
            "headline": "Fast Cloud Compute Without Tracking",
            "body_text": "Support free PDF tools via zero-PII sponsorships.",
            "cta_label": "Explore",
            "target_url": "https://example.org/cloud",
            "badge_text": "SPONSORED",
        },
    )
    assert camp_res.status_code == 201, camp_res.text
    camp_id = camp_res.json()["id"]

    # Public AdSlot fetch records impression without any document metadata
    slot_res = await client.get("/api/v1/ads/slot/processing?surface_path=/tool/compress-pdf")
    assert slot_res.status_code == 200
    creative = slot_res.json()["active_creative"]
    assert creative is not None
    assert creative["campaign_id"] == camp_id

    clk_res = await client.post(
        "/api/v1/ads/clicks",
        json={
            "campaign_id": camp_id,
            "creative_id": creative["creative_id"],
            "placement": "processing",
            "surface_path": "/tool/compress-pdf",
        },
    )
    assert clk_res.status_code == 201

    ads_overview = await client.get("/api/v1/admin/ads/overview")
    assert ads_overview.status_code == 200
    assert ads_overview.json()["total_impressions"] >= 1
    assert ads_overview.json()["total_clicks"] >= 1

    platform_overview = await client.get("/api/v1/admin/overview")
    assert platform_overview.status_code == 200
    assert platform_overview.json()["total_jobs"] >= 2

    # 4. Append-only DB guarantee on ad_impressions & ad_clicks under pdf_platform_app
    async with sf() as session:
        role_name = (await session.execute(text("SELECT current_user"))).scalar_one()
        if role_name == "pdf_platform_app":
            with pytest.raises(ProgrammingError):
                await session.execute(text("DELETE FROM app.ad_impressions"))
            await session.rollback()
            with pytest.raises(ProgrammingError):
                await session.execute(text("UPDATE app.ad_clicks SET placement = 'download'"))
            await session.rollback()


def test_advertising_module_has_zero_document_processing_or_pii_imports() -> None:
    """Enforce static module boundary: advertising must never import documents/processing/users."""
    adv_dir = Path(__file__).resolve().parents[2] / "app" / "modules" / "advertising"
    prohibited = (
        "app.modules.documents",
        "app.modules.processing",
        "app.modules.users",
        "app.modules.organisations",
    )
    for py_file in adv_dir.glob("*.py"):
        src = py_file.read_text(encoding="utf-8")
        for forbidden in prohibited:
            assert forbidden not in src, (
                f"Boundary violation: {forbidden} imported in {py_file.name}"
            )
