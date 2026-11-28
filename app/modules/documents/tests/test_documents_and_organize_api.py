"""End-to-end API, DB, storage, worker, and cross-tenant security tests on PDF_test."""

import io
import uuid
import zipfile
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pypdf
import pytest
from fastapi import FastAPI
from pydantic import AnyHttpUrl, SecretStr
from sqlalchemy import select, text, update
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.constants import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from app.core.security import hash_password
from app.main import create_app
from app.modules.auth.models import UserCredential
from app.modules.documents.models import DocumentAccessLog
from app.modules.organisations.service import OrganisationService
from app.modules.processing.models import ProcessingError, ProcessingJob
from app.modules.users.models import User, UserPreference

pytestmark = [pytest.mark.database, pytest.mark.integration, pytest.mark.security]


def _make_pdf(page_sizes: list[tuple[float, float]], *, password: str | None = None) -> bytes:
    writer = pypdf.PdfWriter()
    for width, height in page_sizes:
        writer.add_blank_page(width=width, height=height)
    if password:
        writer.encrypt(password)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


@pytest.fixture
async def live_api(
    migrated_test_db: tuple[str, str],
    db_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> AsyncIterator[tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path]]:
    _ = db_session_factory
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
        max_upload_bytes=5 * 1024 * 1024,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield app, client, app.state.db_manager.session_factory, storage_dir


async def _create_and_login_user(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    app: FastAPI,
    *,
    username: str,
    email: str,
    display_name: str,
) -> tuple[uuid.UUID, str]:
    pepper = app.state.settings.password_pepper.get_secret_value()
    pw_hash = hash_password("TestPass!2026", pepper=pepper, iterations=100_000)

    async with session_factory() as session, session.begin():
        user = User(
            email=email,
            email_normalized=email.lower(),
            display_name=display_name,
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


async def test_full_upload_preview_organize_split_merge_and_download_workflow(
    live_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path],
) -> None:
    app, client, session_factory, storage_dir = live_api
    org_id, csrf = await _create_and_login_user(
        client,
        session_factory,
        app,
        username="praveen_m1",
        email="praveen_m1@pdfolir.in",
        display_name="Praveen M1",
    )
    csrf_headers = {CSRF_HEADER_NAME: csrf}

    # 1. Check capabilities and hybrid processing route endpoint
    cap_res = await client.get("/api/v1/processing/capabilities")
    assert cap_res.status_code == 200
    tool_keys = {item["tool_key"] for item in cap_res.json()["capabilities"]}
    assert {
        "delete_pages",
        "reorder_pages",
        "rotate_pages",
        "extract_pages",
        "merge_pdfs",
        "split_pdf",
    } <= tool_keys

    route_res = await client.post(
        "/api/v1/processing/route",
        headers=csrf_headers,
        json={
            "operation": "rotate_pages",
            "total_bytes": 500_000,
            "page_count": 5,
            "file_count": 1,
        },
    )
    assert route_res.status_code == 200
    assert route_res.json()["selected_engine"] == "browser"

    # 2. Upload two authentic PDFs
    pdf_1_bytes = _make_pdf([(300, 400), (500, 600), (700, 800)])
    pdf_2_bytes = _make_pdf([(420, 520), (460, 560)])

    up_1 = await client.post(
        "/api/v1/documents/upload",
        headers=csrf_headers,
        data={"organisation_id": str(org_id)},
        files={"file": ("../evil_path/sample_one.pdf", pdf_1_bytes, "application/pdf")},
    )
    assert up_1.status_code == 201, up_1.text
    doc1 = up_1.json()
    assert doc1["page_count"] == 3
    assert doc1["original_filename"] == "sample_one.pdf"
    assert len(doc1["metadata"]["page_boxes"]) == 3
    # Verify files live in private storage directory outside SQL DB
    assert any(storage_dir.rglob("source.pdf"))

    up_2 = await client.post(
        "/api/v1/documents/upload",
        headers=csrf_headers,
        data={"organisation_id": str(org_id)},
        files={"file": ("sample_two.pdf", pdf_2_bytes, "application/pdf")},
    )
    assert up_2.status_code == 201
    doc2 = up_2.json()

    # 3. Preview stream & server thumbnail PNG generation
    content_res = await client.get(
        f"/api/v1/documents/{doc1['id']}/content?organisation_id={org_id}"
    )
    assert content_res.status_code == 200
    assert content_res.content.startswith(b"%PDF-")

    thumb_res = await client.get(
        f"/api/v1/documents/{doc1['id']}/thumbnails/1?organisation_id={org_id}&width=200"
    )
    assert thumb_res.status_code == 200
    assert thumb_res.headers["content-type"] == "image/png"
    assert thumb_res.content.startswith(b"\x89PNG\r\n\x1a\n")

    # 4. Delete page 2
    del_res = await client.post(
        "/api/v1/pdf/organize/delete-pages",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "document_id": doc1["id"],
            "pages_to_delete": [2],
            "output_filename": "deleted_p2.pdf",
        },
    )
    assert del_res.status_code == 201, del_res.text
    del_job = del_res.json()
    assert del_job["status"] == "completed"
    assert len(del_job["outputs"]) == 1
    out_dl = await client.get(
        f"/api/v1/processing/outputs/{del_job['outputs'][0]['id']}/download?organisation_id={org_id}"
    )
    assert out_dl.status_code == 200
    parsed_del = pypdf.PdfReader(io.BytesIO(out_dl.content))
    assert len(parsed_del.pages) == 2

    # 5. Reorder pages [3, 1, 2]
    reord_res = await client.post(
        "/api/v1/pdf/organize/reorder-pages",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "document_id": doc1["id"],
            "page_order": [3, 1, 2],
        },
    )
    assert reord_res.status_code == 201
    reord_out_id = reord_res.json()["outputs"][0]["id"]
    reord_dl = await client.get(
        f"/api/v1/processing/outputs/{reord_out_id}/download?organisation_id={org_id}"
    )
    parsed_reord = pypdf.PdfReader(io.BytesIO(reord_dl.content))
    assert [float(p.mediabox.width) for p in parsed_reord.pages] == [700.0, 300.0, 500.0]

    # 6. Rotate pages
    rot_res = await client.post(
        "/api/v1/pdf/organize/rotate-pages",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "document_id": doc1["id"],
            "page_rotations": {"1": 90, "3": 180},
        },
    )
    assert rot_res.status_code == 201
    rot_dl = await client.get(
        f"/api/v1/processing/outputs/{rot_res.json()['outputs'][0]['id']}/download"
        f"?organisation_id={org_id}"
    )
    parsed_rot = pypdf.PdfReader(io.BytesIO(rot_dl.content))
    assert [int(p.rotation or 0) for p in parsed_rot.pages] == [90, 0, 180]

    # 7. Extract pages [3, 2] + short-lived signed download token
    ext_res = await client.post(
        "/api/v1/pdf/organize/extract-pages",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "document_id": doc1["id"],
            "pages": [3, 2],
        },
    )
    assert ext_res.status_code == 201
    ext_out_id = ext_res.json()["outputs"][0]["id"]
    tok_res = await client.post(
        f"/api/v1/processing/outputs/{ext_out_id}/download-token?organisation_id={org_id}",
        headers=csrf_headers,
    )
    assert tok_res.status_code == 200
    signed_dl = await client.get(tok_res.json()["download_url"])
    assert signed_dl.status_code == 200
    assert len(pypdf.PdfReader(io.BytesIO(signed_dl.content)).pages) == 2

    # 8. Merge two PDFs -> 5 pages
    merge_res = await client.post(
        "/api/v1/pdf/organize/merge",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "document_ids": [doc1["id"], doc2["id"]],
            "output_filename": "combined.pdf",
        },
    )
    assert merge_res.status_code == 201
    merge_dl = await client.get(
        f"/api/v1/processing/outputs/{merge_res.json()['outputs'][0]['id']}/download"
        f"?organisation_id={org_id}"
    )
    assert len(pypdf.PdfReader(io.BytesIO(merge_dl.content)).pages) == 5

    # 9. Split PDF by ranges + ZIP package
    split_res = await client.post(
        "/api/v1/pdf/organize/split",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "document_id": doc1["id"],
            "mode": "ranges",
            "ranges": ["1-2", "3"],
            "include_zip": True,
        },
    )
    assert split_res.status_code == 201
    split_outputs = split_res.json()["outputs"]
    assert len(split_outputs) == 3
    zip_out = next(item for item in split_outputs if item["mime_type"] == "application/zip")
    zip_dl = await client.get(
        f"/api/v1/processing/outputs/{zip_out['id']}/download?organisation_id={org_id}"
    )
    with zipfile.ZipFile(io.BytesIO(zip_dl.content)) as zf:
        assert len(zf.namelist()) == 2

    # 10. Failure audit: deleting all pages records failed job + ProcessingError
    bad_del = await client.post(
        "/api/v1/pdf/organize/delete-pages",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "document_id": doc1["id"],
            "pages_to_delete": [1, 2, 3],
        },
    )
    assert bad_del.status_code == 400
    assert bad_del.json()["error"]["code"] == "CANNOT_DELETE_ALL_PAGES"

    async with session_factory() as session:
        failed_jobs = list(
            (await session.execute(select(ProcessingJob).where(ProcessingJob.status == "failed")))
            .scalars()
            .all()
        )
        assert len(failed_jobs) == 1
        err_row = (
            await session.execute(
                select(ProcessingError).where(ProcessingError.job_id == failed_jobs[0].id)
            )
        ).scalar_one()
        assert err_row.error_code == "CANNOT_DELETE_ALL_PAGES"

    # 11. Processing history list + record browser run + soft delete document
    br_res = await client.post(
        "/api/v1/processing/jobs/record-browser",
        headers=csrf_headers,
        json={
            "organisation_id": str(org_id),
            "tool_key": "rotate_pages",
            "input_document_ids": [doc1["id"]],
            "parameters": {"rotate_all_degrees": 90},
            "output_page_count": 3,
            "output_byte_size": 1200,
            "duration_ms": 14,
            "status": "completed",
        },
    )
    assert br_res.status_code == 201

    hist_res = await client.get(f"/api/v1/processing/jobs?organisation_id={org_id}")
    assert hist_res.status_code == 200
    assert hist_res.json()["total"] >= 8

    del_doc = await client.delete(
        f"/api/v1/documents/{doc2['id']}?organisation_id={org_id}",
        headers=csrf_headers,
    )
    assert del_doc.status_code == 200


async def test_security_validation_cross_tenant_idor_and_append_only_logs(
    live_api: tuple[FastAPI, httpx.AsyncClient, async_sessionmaker[AsyncSession], Path],
) -> None:
    app, client_a, session_factory, _storage_dir = live_api
    org_a, csrf_a = await _create_and_login_user(
        client_a,
        session_factory,
        app,
        username="owner_alpha",
        email="alpha@pdfolir.in",
        display_name="Alpha Owner",
    )

    # CSRF missing check on upload
    no_csrf = await client_a.post(
        "/api/v1/documents/upload",
        data={"organisation_id": str(org_a)},
        files={"file": ("doc.pdf", _make_pdf([(612, 792)]), "application/pdf")},
    )
    assert no_csrf.status_code == 403

    # Spoofed extension / bad signature rejected before persistence
    bad_sig = await client_a.post(
        "/api/v1/documents/upload",
        headers={CSRF_HEADER_NAME: csrf_a},
        data={"organisation_id": str(org_a)},
        files={"file": ("malware.pdf", b"MZ\x90\x00not_a_pdf", "application/pdf")},
    )
    assert bad_sig.status_code == 415

    # Encrypted PDF accepted for metadata inspection, blocked from structural manipulation
    enc_res = await client_a.post(
        "/api/v1/documents/upload",
        headers={CSRF_HEADER_NAME: csrf_a},
        data={"organisation_id": str(org_a)},
        files={
            "file": ("locked.pdf", _make_pdf([(612, 792)], password="secret"), "application/pdf")
        },
    )
    assert enc_res.status_code == 201
    assert enc_res.json()["is_encrypted"] is True

    enc_edit = await client_a.post(
        "/api/v1/pdf/organize/rotate-pages",
        headers={CSRF_HEADER_NAME: csrf_a},
        json={
            "organisation_id": str(org_a),
            "document_id": enc_res.json()["id"],
            "rotate_all_degrees": 90,
        },
    )
    assert enc_edit.status_code == 422
    assert enc_edit.json()["error"]["code"] == "PDF_ENCRYPTED_UNSUPPORTED"

    # Valid upload by User A + download token
    up_a = await client_a.post(
        "/api/v1/documents/upload",
        headers={CSRF_HEADER_NAME: csrf_a},
        data={"organisation_id": str(org_a)},
        files={
            "file": ("alpha_secret.pdf", _make_pdf([(612, 792), (612, 792)]), "application/pdf")
        },
    )
    assert up_a.status_code == 201
    doc_a_id = up_a.json()["id"]

    job_a = await client_a.post(
        "/api/v1/pdf/organize/delete-pages",
        headers={CSRF_HEADER_NAME: csrf_a},
        json={
            "organisation_id": str(org_a),
            "document_id": doc_a_id,
            "pages_to_delete": [2],
        },
    )
    assert job_a.status_code == 201
    out_a_id = job_a.json()["outputs"][0]["id"]
    tok_a_res = await client_a.post(
        f"/api/v1/processing/outputs/{out_a_id}/download-token?organisation_id={org_a}",
        headers={CSRF_HEADER_NAME: csrf_a},
    )
    token_url_a = tok_a_res.json()["download_url"]

    # Independent HTTP client for User B (Tenant Beta)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client_b:
        org_b, csrf_b = await _create_and_login_user(
            client_b,
            session_factory,
            app,
            username="tenant_beta",
            email="beta@pdfolir.in",
            display_name="Beta User",
        )

        # User B cannot read User A document inside org_a OR spoof org_b
        assert (
            await client_b.get(f"/api/v1/documents/{doc_a_id}?organisation_id={org_a}")
        ).status_code == 404
        assert (
            await client_b.get(f"/api/v1/documents/{doc_a_id}?organisation_id={org_b}")
        ).status_code == 404
        assert (
            await client_b.get(f"/api/v1/documents/{doc_a_id}/content?organisation_id={org_a}")
        ).status_code == 404
        assert (
            await client_b.get(f"/api/v1/documents/{doc_a_id}/thumbnails/1?organisation_id={org_a}")
        ).status_code == 404
        assert (
            await client_b.get(
                f"/api/v1/processing/outputs/{out_a_id}/download?organisation_id={org_a}"
            )
        ).status_code == 404
        assert (
            await client_b.post(
                "/api/v1/pdf/organize/delete-pages",
                headers={CSRF_HEADER_NAME: csrf_b},
                json={
                    "organisation_id": str(org_a),
                    "document_id": doc_a_id,
                    "pages_to_delete": [1],
                },
            )
        ).status_code == 404
        assert (await client_b.get(token_url_a)).status_code == 403

    # Verify least-privilege DB user pdf_platform_app cannot UPDATE document_access_logs
    async with session_factory() as session:
        current_role = (await session.execute(text("SELECT current_user"))).scalar_one()
        assert current_role == "pdf_platform_app"
        with pytest.raises(ProgrammingError):
            await session.execute(
                update(DocumentAccessLog)
                .where(DocumentAccessLog.document_id == uuid.UUID(doc_a_id))
                .values(action="deleted")
            )
        await session.rollback()
