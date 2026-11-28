"""API integration tests for Zero-Knowledge Shares, QR Mobile Scanner, PII Shield & QA Auto-Fix."""

import base64
import io
import json
import os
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
from PIL import Image
from pydantic import AnyHttpUrl, SecretStr
from reportlab.pdfgen import canvas
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

pytestmark = [pytest.mark.database, pytest.mark.integration, pytest.mark.security]


def _make_sample_pdf(lines: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.setFont("Helvetica", 12)
    for idx, line in enumerate(lines):
        c.drawString(44, 740 - idx * 20, line)
    c.showPage()
    c.save()
    return buf.getvalue()


def _make_png_bytes() -> bytes:
    img = Image.new("RGB", (320, 220), (139, 92, 246))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture
async def features_api(
    migrated_test_db: tuple[str, str],
    tmp_path: Path,
) -> AsyncIterator[tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path]]:
    app_url, _mig_url = migrated_test_db
    storage_dir = tmp_path / "storage"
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
        local_storage_root=str(storage_dir),
        max_upload_bytes=10 * 1024 * 1024,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield app, client, app.state.db_manager.session_factory, storage_dir


async def _login_workspace_user(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    app: FastAPI,
) -> tuple[uuid.UUID, str]:
    pepper = app.state.settings.password_pepper.get_secret_value()
    pw_hash = hash_password("TestPass!2026", pepper=pepper, iterations=100_000)
    run_tag = uuid.uuid4().hex[:8]
    username = f"feature_{run_tag}"
    email = f"{username}@example.com"

    async with session_factory() as session, session.begin():
        user = User(
            email=email,
            email_normalized=email.lower(),
            display_name="Feature Tester",
            platform_role="user",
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
            display_name="Feature Tester",
        )
        org_id = org.id

    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "TestPass!2026"},
    )
    assert login_res.status_code == 200, login_res.text
    csrf_token = client.cookies.get(CSRF_COOKIE_NAME) or ""
    assert csrf_token
    return org_id, csrf_token


async def test_ephemeral_share_burn_after_download_and_csp_headers(
    features_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path],
) -> None:
    _app, client, _sf, storage_dir = features_api
    iv_b64 = base64.urlsafe_b64encode(os.urandom(12)).decode("ascii").rstrip("=")
    opaque_ciphertext = b"\xde\xad\xbe\xef" * 64

    create_res = await client.post(
        "/api/v1/shares",
        data={
            "iv_b64": iv_b64,
            "mime_type": "application/pdf",
            "encrypted_filename": "sealed_contract.pdf",
            "ttl_hours": "12",
            "max_downloads": "1",
        },
        files={"ciphertext": ("cipher.bin", opaque_ciphertext, "application/octet-stream")},
    )
    assert create_res.status_code == 201
    assert "content-security-policy" in create_res.headers
    created = create_res.json()
    share_id = created["share_id"]
    assert created["remaining_downloads"] == 1

    cipher_path = storage_dir / "shares" / share_id / "cipher.bin"
    assert cipher_path.is_file()

    meta_res = await client.get(f"/api/v1/shares/{share_id}")
    assert meta_res.status_code == 200
    assert meta_res.json()["burned"] is False

    consume_res = await client.post(f"/api/v1/shares/{share_id}/consume")
    assert consume_res.status_code == 200
    assert consume_res.content == opaque_ciphertext
    assert consume_res.headers["x-share-iv-b64"] == iv_b64
    assert consume_res.headers["x-share-remaining-downloads"] == "0"
    assert not cipher_path.exists()

    burned_meta = await client.get(f"/api/v1/shares/{share_id}")
    assert burned_meta.status_code == 200
    assert burned_meta.json()["burned"] is True

    second_consume = await client.post(f"/api/v1/shares/{share_id}/consume")
    assert second_consume.status_code == 404
    assert second_consume.json()["error"]["code"] == "SHARE_BURNED_OR_EXPIRED"


async def test_qr_scanner_room_hmac_guard_jpeg_sanitization_and_pdf_build(
    features_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path],
) -> None:
    _app, client, _sf, storage_dir = features_api

    room_res = await client.post(
        "/api/v1/scanner/rooms",
        params={"origin_hint": "http://localhost:5173"},
    )
    assert room_res.status_code == 201
    room = room_res.json()
    room_id = room["room_id"]
    token = room["pairing_token"]
    assert "<svg" in room["qr_svg"]
    assert room["qr_payload"].startswith(f"http://localhost:5173/mobile-scan/{room_id}#t=")

    bad_token_res = await client.get(
        f"/api/v1/scanner/rooms/{room_id}/frames",
        params={"token": "wrong-token-value-123456"},
    )
    assert bad_token_res.status_code == 403

    png_bytes = _make_png_bytes()
    up_res = await client.post(
        f"/api/v1/scanner/rooms/{room_id}/frames",
        data={"token": token},
        files={"image": ("capture.png", png_bytes, "image/png")},
    )
    assert up_res.status_code == 201
    up_body = up_res.json()
    assert up_body["frame_count"] == 1
    frame_id = up_body["frame"]["frame_id"]

    jpg_res = await client.get(
        f"/api/v1/scanner/rooms/{room_id}/frames/{frame_id}/content",
        params={"token": token},
    )
    assert jpg_res.status_code == 200
    assert jpg_res.content.startswith(b"\xff\xd8")

    pdf_res = await client.post(
        f"/api/v1/scanner/rooms/{room_id}/assemble-pdf",
        json={"token": token, "output_filename": "receipt_scan.pdf"},
    )
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF-")
    reader = pypdf.PdfReader(io.BytesIO(pdf_res.content))
    assert len(reader.pages) == 1

    del_res = await client.delete(
        f"/api/v1/scanner/rooms/{room_id}",
        params={"token": token},
    )
    assert del_res.status_code == 204
    assert not (storage_dir / "scanner" / room_id / f"{frame_id}.jpg").exists()

    after_del = await client.get(
        f"/api/v1/scanner/rooms/{room_id}/frames",
        params={"token": token},
    )
    assert after_del.status_code == 404


async def test_public_and_workspace_pii_shield_and_qa_auto_fix(
    features_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path],
) -> None:
    app, client, session_factory, _storage_dir = features_api
    org_id, csrf_token = await _login_workspace_user(client, session_factory, app)
    sample_pdf = _make_sample_pdf(
        [
            "Employee record: bob.jones@example.com | SSN: 123-45-6789",
            "Card: 4111 1111 1111 1111",
        ]
    )

    pub_scan = await client.post(
        "/api/v1/pdf/public/execute",
        data={"operation": "inspect_pii", "params_json": "{}"},
        files=[("files", ("record.pdf", sample_pdf, "application/pdf"))],
    )
    assert pub_scan.status_code == 200
    scan_json = pub_scan.json()
    assert "bob.jones@example.com" in scan_json["inspection"]["categories"]["emails"]

    pub_fix = await client.post(
        "/api/v1/pdf/public/execute",
        data={
            "operation": "auto_fix_health",
            "params_json": json.dumps({"target_page_size": "a4", "output_filename": "fixed.pdf"}),
        },
        files=[("files", ("record.pdf", sample_pdf, "application/pdf"))],
    )
    assert pub_fix.status_code == 200
    assert pub_fix.content.startswith(b"%PDF-")

    up_doc = await client.post(
        "/api/v1/documents/upload",
        data={"organisation_id": str(org_id)},
        files={"file": ("workspace_pii.pdf", sample_pdf, "application/pdf")},
        headers={CSRF_HEADER_NAME: csrf_token},
    )
    assert up_doc.status_code == 201, up_doc.text
    doc_id = up_doc.json()["id"]

    ws_scan = await client.post(
        "/api/v1/pdf/security/pii-scan",
        json={"organisation_id": str(org_id), "document_id": doc_id},
        headers={CSRF_HEADER_NAME: csrf_token},
    )
    assert ws_scan.status_code == 201, ws_scan.text
    assert ws_scan.json()["status"] == "completed"
    assert (
        "123-45-6789" in ws_scan.json()["result_summary"]["details"]["categories"]["government_ids"]
    )

    ws_fix = await client.post(
        "/api/v1/pdf/qa/auto-fix",
        json={
            "organisation_id": str(org_id),
            "document_id": doc_id,
            "target_page_size": "letter",
            "output_filename": "ws_fixed.pdf",
        },
        headers={CSRF_HEADER_NAME: csrf_token},
    )
    assert ws_fix.status_code == 201
    assert ws_fix.json()["status"] == "completed"
    assert len(ws_fix.json()["outputs"]) == 1


async def _login_role_user(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    app: FastAPI,
    *,
    platform_role: str,
) -> tuple[uuid.UUID, str]:
    pepper = app.state.settings.password_pepper.get_secret_value()
    pw_hash = hash_password("TestPass!2026", pepper=pepper, iterations=100_000)
    run_tag = uuid.uuid4().hex[:8]
    username = f"{platform_role}_{run_tag}"
    email = f"{username}@example.com"

    async with session_factory() as session, session.begin():
        user = User(
            email=email,
            email_normalized=email.lower(),
            display_name=f"{platform_role.title()} Tester",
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
        await OrganisationService().create_personal_organisation(
            session,
            user_id=user.id,
            display_name=user.display_name,
        )
        uid = user.id

    login_res = await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "TestPass!2026"},
    )
    assert login_res.status_code == 200, login_res.text
    csrf_token = client.cookies.get(CSRF_COOKIE_NAME) or ""
    assert csrf_token
    return uid, csrf_token


async def test_leads_revenue_controls_features_and_ad_maintenance_rbac(
    features_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path],
) -> None:
    app, client, sf, _storage_dir = features_api

    # 1. Public lead capture (Origin validated + rate-limited)
    bad_origin_lead = await client.post(
        "/api/v1/leads",
        headers={"Origin": "https://evil.example"},
        json={"name": "Attacker", "email": "att@evil.example", "interest_type": "sponsor"},
    )
    assert bad_origin_lead.status_code == 403

    lead_res = await client.post(
        "/api/v1/leads",
        json={
            "name": "Priya Sponsor",
            "email": "priya@sponsor.example",
            "company": "SponsorLabs",
            "interest_type": "sponsor",
            "message": "Book processing slot for Q4",
            "source_path": "/tool/pdf-editor",
        },
    )
    assert lead_res.status_code == 201, lead_res.text
    lead_id = lead_res.json()["id"]

    # 2. Non-admin member cannot read/mutate admin leads, revenue, features, controls, or users
    member_id, member_csrf = await _login_role_user(client, sf, app, platform_role="user")
    for path in (
        "/api/v1/admin/leads",
        "/api/v1/admin/revenue",
        "/api/v1/admin/controls/settings",
        "/api/v1/admin/controls/features",
        "/api/v1/admin/controls/users",
    ):
        denied = await client.get(path)
        assert denied.status_code == 403, f"Expected 403 for {path}, got {denied.status_code}"

    # 3. Admin signs in and exercises full command center
    admin_id, admin_csrf = await _login_role_user(client, sf, app, platform_role="admin")
    ah = {CSRF_HEADER_NAME: admin_csrf}

    # Qualify lead & assign pipeline deal value
    patch_lead = await client.patch(
        f"/api/v1/admin/leads/{lead_id}",
        headers=ah,
        json={"status": "qualified", "estimated_deal_cents": 150000},
    )
    assert patch_lead.status_code == 200
    assert patch_lead.json()["status"] == "qualified"

    # Log direct revenue entry
    rev_create = await client.post(
        "/api/v1/admin/revenue",
        headers=ah,
        json={
            "title": "Q4 Processing Slot Retainer",
            "source_type": "sponsor_deal",
            "counterparty": "SponsorLabs",
            "amount_cents": 200000,
            "currency": "USD",
            "billing_cycle": "monthly",
            "status": "received",
            "reference_code": "SP-2026-Q4",
        },
    )
    assert rev_create.status_code == 201, rev_create.text
    rev_id = rev_create.json()["id"]

    # Launch priced ad campaign -> serve slot -> click -> compute ad estimated revenue
    adv = await client.post(
        "/api/v1/admin/ads/advertisers",
        headers=ah,
        json={"name": "VaultStorage"},
    )
    assert adv.status_code == 201
    camp = await client.post(
        "/api/v1/admin/ads/campaigns",
        headers=ah,
        json={
            "advertiser_id": adv.json()["id"],
            "title": "Vault Download Sponsorship",
            "placement": "download",
            "priority": 1,
            "headline": "Zero-Knowledge Cloud Backup",
            "body_text": "Private backups without telemetry.",
            "cta_label": "Try Vault",
            "target_url": "https://example.org/vault",
            "cpm_cents": 1000,
            "cpc_cents": 500,
            "flat_fee_cents": 10000,
        },
    )
    assert camp.status_code == 201
    camp_id = camp.json()["id"]

    slot_res = await client.get("/api/v1/ads/slot/download?surface_path=/tool/compress-pdf")
    assert slot_res.status_code == 200
    assert slot_res.json()["active_creative"] is not None
    cr_id = slot_res.json()["active_creative"]["creative_id"]

    clk = await client.post(
        "/api/v1/ads/clicks",
        json={
            "campaign_id": camp_id,
            "creative_id": cr_id,
            "placement": "download",
            "surface_path": "/tool/compress-pdf",
        },
    )
    assert clk.status_code == 201

    rev_overview = await client.get("/api/v1/admin/revenue")
    assert rev_overview.status_code == 200
    rev_json = rev_overview.json()
    assert rev_json["direct_received_cents"] >= 200000
    assert rev_json["ad_estimated_cents"] >= 10500
    assert rev_json["total_revenue_cents"] >= 210500

    # Add New Feature -> check /api/v1/platform/config -> toggle maintenance -> delete
    feat = await client.post(
        "/api/v1/admin/controls/features",
        headers=ah,
        json={
            "feature_key": "batch-seal-pro",
            "label": "Batch QR Seal",
            "description": "Batch stamp SHA-256 verification seals onto PDF packs.",
            "category": "security",
            "icon": "🛡️",
            "icon_bg": "#10B981",
            "route_path": "/verify-signature",
            "execution_mode": "hybrid",
            "status": "live",
            "is_new": True,
            "is_public": True,
            "sort_order": 25,
        },
    )
    assert feat.status_code == 201, feat.text
    feat_id = feat.json()["id"]

    pub_cfg = await client.get("/api/v1/platform/config")
    assert pub_cfg.status_code == 200
    assert any(f["feature_key"] == "batch-seal-pro" for f in pub_cfg.json()["features"])

    # Admin Ad Maintenance switch: pause ads_global_enabled & public_leads_enabled
    upd_ctrl = await client.patch(
        "/api/v1/admin/controls/settings",
        headers=ah,
        json={
            "ads_global_enabled": False,
            "public_leads_enabled": False,
            "maintenance_mode": True,
            "maintenance_message": "Upgrading workers",
        },
    )
    assert upd_ctrl.status_code == 200
    paused_slot = await client.get("/api/v1/ads/slot/download")
    assert paused_slot.status_code == 200
    assert paused_slot.json()["ads_enabled"] is False
    assert paused_slot.json()["active_creative"] is None

    paused_lead = await client.post(
        "/api/v1/leads",
        json={"name": "Bob", "email": "bob@example.com", "interest_type": "newsletter"},
    )
    assert paused_lead.status_code == 503

    # Restore controls cleanly & verify admin overview
    await client.patch(
        "/api/v1/admin/controls/settings",
        headers=ah,
        json={"ads_global_enabled": True, "public_leads_enabled": True, "maintenance_mode": False},
    )

    overview = await client.get("/api/v1/admin/overview")
    assert overview.status_code == 200
    ov = overview.json()
    assert ov["total_leads"] >= 1
    assert ov["qualified_leads"] >= 1
    assert ov["total_revenue_cents"] >= 210500
    assert ov["active_custom_features"] >= 1

    # Admin self-lockout guard + suspend/reactivate member
    self_demote = await client.patch(
        f"/api/v1/admin/controls/users/{admin_id}",
        headers=ah,
        json={"platform_role": "user"},
    )
    assert self_demote.status_code == 400
    assert self_demote.json()["error"]["code"] == "SELF_GOVERNANCE_BLOCKED"

    susp = await client.patch(
        f"/api/v1/admin/controls/users/{member_id}",
        headers=ah,
        json={"status": "suspended"},
    )
    assert susp.status_code == 200
    assert susp.json()["status"] == "suspended"

    # Cleanup feature, revenue, campaign
    assert (
        await client.delete(f"/api/v1/admin/controls/features/{feat_id}", headers=ah)
    ).status_code == 200
    assert (await client.delete(f"/api/v1/admin/revenue/{rev_id}", headers=ah)).status_code == 200
    assert (
        await client.delete(f"/api/v1/admin/ads/campaigns/{camp_id}", headers=ah)
    ).status_code == 200
    assert member_csrf


def test_leads_and_administration_module_boundaries_clean() -> None:
    """Ensure leads, administration, and api_keys preserve strict module boundaries."""
    modules_dir = Path(__file__).resolve().parents[2] / "app" / "modules"
    for mod in ("leads", "administration", "api_keys"):
        for py_file in (modules_dir / mod).glob("*.py"):
            src = py_file.read_text(encoding="utf-8")
            for forbidden in (
                "app.modules.documents",
                "app.modules.processing",
                "app.modules.advertising.models",
                "app.modules.advertising.repository",
                "app.modules.users.models",
                "app.modules.users.repository",
            ):
                assert forbidden not in src, f"{forbidden} imported inside {mod}/{py_file.name}"


async def test_sponsor_pending_approval_multi_company_ad_loop_and_partner_api_keys(
    features_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path],
) -> None:
    app, client, sf, _storage_dir = features_api

    # 1. Two independent sponsors submit campaigns -> BOTH MUST remain hidden until Admin approves
    alpha_req = await client.post(
        "/api/v1/ads/sponsor-requests",
        json={
            "company_name": "Alpha Storage Co",
            "contact_email": "ads@alpha.example",
            "website_url": "https://alpha.example.org",
            "placement_scope": "all_stages",
            "headline": "Alpha Encrypted Drive",
            "body_text": "Sync PDFs cleanly with zero tracking.",
            "cta_label": "Try Alpha",
            "target_url": "https://alpha.example.org/pdf",
            "badge_text": "SPONSORED",
            "proposed_flat_fee_cents": 25000,
        },
    )
    assert alpha_req.status_code == 201, alpha_req.text
    assert alpha_req.json()["approval_status"] == "pending"
    alpha_camp_ids = alpha_req.json()["campaign_ids"]
    assert len(alpha_camp_ids) == 3

    beta_req = await client.post(
        "/api/v1/ads/sponsor-requests",
        json={
            "company_name": "Beta Vault Corp",
            "contact_email": "growth@beta.example",
            "website_url": "https://beta.example.org",
            "placement_scope": "all_stages",
            "headline": "Beta Hardware Keys",
            "body_text": "Protect enterprise workspace identities cleanly.",
            "cta_label": "Try Beta",
            "target_url": "https://beta.example.org/keys",
            "badge_text": "PARTNER",
            "proposed_cpm_cents": 600,
        },
    )
    assert beta_req.status_code == 201, beta_req.text
    assert beta_req.json()["approval_status"] == "pending"
    beta_camp_ids = beta_req.json()["campaign_ids"]
    assert len(beta_camp_ids) == 3

    # Neither unapproved sponsor appears in public slots
    pre_slot = await client.get("/api/v1/ads/slot/starting")
    assert pre_slot.status_code == 200
    pre_headlines = {c["headline"] for c in pre_slot.json().get("loop_creatives", [])}
    assert "Alpha Encrypted Drive" not in pre_headlines
    assert "Beta Hardware Keys" not in pre_headlines

    # 2. Partner API key application -> starts in Pending Approval
    pk_req = await client.post(
        "/api/v1/partner-keys/request",
        json={
            "company_name": "Gamma ERP Automation",
            "contact_email": "api@gamma.example",
            "plan_tier": "growth_metered",
            "use_case": "Automated PDF redaction and QA health inspection.",
        },
    )
    assert pk_req.status_code == 201, pk_req.text
    pk_json = pk_req.json()
    assert pk_json["approval_status"] == "pending"
    pk_id = pk_json["id"]

    # External execute without API key rejected
    no_key_exec = await client.post(
        "/api/v1/external/pdf/execute", data={"operation": "inspect_pii"}
    )
    assert no_key_exec.status_code == 401

    # 3. Admin signs in, configures 12s rotation interval, blocks PATCH bypass, approves companies
    _admin_id, admin_csrf = await _login_role_user(client, sf, app, platform_role="admin")
    ah = {CSRF_HEADER_NAME: admin_csrf}

    try:
        bypass = await client.patch(
            f"/api/v1/admin/ads/campaigns/{alpha_camp_ids[0]}",
            headers=ah,
            json={"status": "active"},
        )
        assert bypass.status_code == 403
        assert bypass.json()["error"]["code"] == "AD_APPROVAL_REQUIRED"

        await client.patch(
            "/api/v1/admin/controls/settings",
            headers=ah,
            json={"ad_rotation_interval_seconds": 12},
        )

        for cid in (*alpha_camp_ids, *beta_camp_ids):
            app_res = await client.post(f"/api/v1/admin/ads/campaigns/{cid}/approve", headers=ah)
            assert app_res.status_code == 200, app_res.text
            assert app_res.json()["approval_status"] == "approved"
            assert app_res.json()["status"] == "active"

        # Both approved companies appear in Ad Loop; starting & processing offset differently
        start_slot = await client.get("/api/v1/ads/slot/starting")
        proc_slot = await client.get("/api/v1/ads/slot/processing")
        assert start_slot.status_code == 200
        assert proc_slot.status_code == 200
        s_data = start_slot.json()
        p_data = proc_slot.json()
        assert s_data["rotation_interval_seconds"] == 12
        assert s_data["total_active_in_slot"] >= 2
        s_companies = [c["advertiser_name"] for c in s_data["loop_creatives"]]
        assert "Alpha Storage Co" in s_companies
        assert "Beta Vault Corp" in s_companies
        assert (
            s_data["active_creative"]["advertiser_name"]
            != p_data["active_creative"]["advertiser_name"]
        )

        # Anonymous impression tracking increments view telemetry
        imp_res = await client.post(
            "/api/v1/ads/impressions",
            json={
                "campaign_id": s_data["active_creative"]["campaign_id"],
                "creative_id": s_data["active_creative"]["creative_id"],
                "placement": "starting",
                "surface_path": "/",
            },
        )
        assert imp_res.status_code == 201

        # Explicit rejection removes campaign from loop and records rejection reason
        rej_res = await client.post(
            f"/api/v1/admin/ads/campaigns/{beta_camp_ids[0]}/reject",
            headers=ah,
            json={"reason": "Creative link expired"},
        )
        assert rej_res.status_code == 200
        assert rej_res.json()["message"] == "Campaign rejected."

        ads_ov = await client.get("/api/v1/admin/ads/overview")
        assert ads_ov.status_code == 200
        rej_matches = [c for c in ads_ov.json()["campaigns"] if c["id"] == beta_camp_ids[0]]
        assert len(rej_matches) == 1
        assert rej_matches[0]["approval_status"] == "rejected"
        assert rej_matches[0]["status"] == "rejected"
        assert rej_matches[0]["rejection_reason"] == "Creative link expired"

        after_reject_slot = await client.get("/api/v1/ads/slot/starting")
        remaining_headlines = {c["headline"] for c in after_reject_slot.json()["loop_creatives"]}
        assert "Beta Hardware Keys" not in remaining_headlines
        assert "Alpha Encrypted Drive" in remaining_headlines

        # 4. Partner API Key approval -> /external/pdf/execute -> metered -> revoke blocks key
        pk_approve = await client.post(f"/api/v1/admin/partner-keys/{pk_id}/approve", headers=ah)
        assert pk_approve.status_code == 200, pk_approve.text
        issued_secret = pk_approve.json()["plaintext_api_key"]
        assert issued_secret.startswith("pdfolir_live_")

        sample_pdf = _make_sample_pdf(
            ["Contact ops@gamma.example immediately regarding 555-234-5678."]
        )
        exec_ok = await client.post(
            "/api/v1/external/pdf/execute",
            headers={"X-API-Key": issued_secret},
            data={"operation": "inspect_pii", "params_json": "{}"},
            files=[("files", ("partner_check.pdf", sample_pdf, "application/pdf"))],
        )
        assert exec_ok.status_code == 200, exec_ok.text
        assert exec_ok.json()["operation"] == "inspect_pii"

        pk_list = await client.get("/api/v1/admin/partner-keys")
        assert pk_list.status_code == 200
        matching = [row for row in pk_list.json()["items"] if row["id"] == pk_id]
        assert len(matching) == 1
        assert matching[0]["requests_count"] >= 1
        assert matching[0]["approval_status"] == "approved"

        revoke_res = await client.post(f"/api/v1/admin/partner-keys/{pk_id}/revoke", headers=ah)
        assert revoke_res.status_code == 200
        assert revoke_res.json()["approval_status"] == "revoked"

        revoked_exec = await client.post(
            "/api/v1/external/pdf/execute",
            headers={"X-API-Key": issued_secret},
            data={"operation": "inspect_pii", "params_json": "{}"},
            files=[("files", ("partner_check.pdf", sample_pdf, "application/pdf"))],
        )
        assert revoked_exec.status_code == 403
    finally:
        # Always clean test campaigns and restore 8s rotation interval so sibling tests start clean
        await client.patch(
            "/api/v1/admin/controls/settings",
            headers=ah,
            json={"ad_rotation_interval_seconds": 8},
        )
        for cid in (*alpha_camp_ids, *beta_camp_ids):
            await client.delete(f"/api/v1/admin/ads/campaigns/{cid}", headers=ah)
