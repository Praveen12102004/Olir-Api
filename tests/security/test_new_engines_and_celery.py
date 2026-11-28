"""Pure PDF engine & warm Celery worker dispatcher regression tests."""

import io

import pikepdf
import pypdf
import pytest
from app.core.exceptions import ConfigurationError
from app.engines.pdf.compare_and_qa import PDFCompareAndQAService
from app.engines.pdf.forms_and_sign import PDFFormsAndSignService
from app.engines.pdf.security_ops import PDFSecurityService
from app.workers import CeleryWorkerDispatcher, WorkerTaskRequest
from reportlab.pdfgen import canvas

pytestmark = pytest.mark.security


def _build_pdf(
    lines: list[str],
    *,
    width: float = 500.0,
    height: float = 700.0,
    with_js: bool = False,
) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(width, height))
    c.setAuthor("Confidential Author")
    c.setFont("Helvetica", 11)
    for idx, line in enumerate(lines):
        c.drawString(36, height - 48 - idx * 18, line)
    c.showPage()
    c.save()
    raw = buf.getvalue()
    if not with_js:
        return raw
    with pikepdf.open(io.BytesIO(raw)) as pdf:
        pdf.Root["/OpenAction"] = pikepdf.Dictionary(
            S=pikepdf.Name("/JavaScript"),
            JS="app.alert('xss');",
        )
        out = io.BytesIO()
        pdf.save(out)
        return out.getvalue()


def test_inspect_pii_candidates_luhn_and_metadata_detection() -> None:
    sample_pdf = _build_pdf(
        [
            "Contact: alice.security@example.com or +1 (415) 555-0199",
            "Luhn card: 4111 1111 1111 1111 | Invalid Luhn: 4111 1111 1111 1112",
            "Tax IDs: 123-45-6789 and ABCDE1234F | Link: https://portal.example.org/docs",
        ]
    )
    report = PDFSecurityService.inspect_pii_candidates(sample_pdf)

    assert report["page_count"] == 1
    assert "alice.security@example.com" in report["categories"]["emails"]
    assert any("415" in phone for phone in report["categories"]["phones"])
    assert "4111 1111 1111 1111" in report["categories"]["financial_cards"]
    assert "4111 1111 1111 1112" not in report["categories"]["financial_cards"]
    assert "123-45-6789" in report["categories"]["government_ids"]
    assert "ABCDE1234F" in report["categories"]["government_ids"]
    assert report["has_metadata_risk"] is True
    assert report["total_sensitive_matches"] >= 4


def test_compare_pdfs_emits_structured_hunks_and_report() -> None:
    left_pdf = _build_pdf(["Agreement Term: Net 30 days.", "Confidentiality survives 2 years."])
    right_pdf = _build_pdf(["Agreement Term: Net 45 days.", "Confidentiality survives 5 years."])

    artifact, meta = PDFCompareAndQAService.compare_pdfs(left_pdf, right_pdf)
    assert artifact.data.startswith(b"%PDF-")
    assert meta["total_changed_pages"] == 1
    page_report = meta["pages"][0]
    assert page_report["changed"] is True
    hunk_ops = {h["op"] for h in page_report["hunks"]}
    assert "add" in hunk_ops
    assert "del" in hunk_ops


def test_auto_fix_pdf_health_removes_active_js_and_normalizes_a4() -> None:
    risky_pdf = _build_pdf(
        ["Health fix check with active script and custom page dimensions."],
        width=500.0,
        height=700.0,
        with_js=True,
    )
    artifact, meta = PDFCompareAndQAService.auto_fix_pdf_health(
        risky_pdf,
        target_page_size="a4",
        output_filename="remediated.pdf",
    )

    assert meta["before_score"] < 100
    assert meta["after_score"] == 100
    assert meta["score_delta"] > 0
    assert "stripped_active_scripts_and_metadata" in meta["actions_applied"]
    assert "normalized_pages_to_a4" in meta["actions_applied"]

    fixed_reader = pypdf.PdfReader(io.BytesIO(artifact.data))
    box = fixed_reader.pages[0].mediabox
    assert abs(float(box.width) - 595.28) < 1.0
    assert abs(float(box.height) - 841.89) < 1.0


def test_sign_pdf_simple_embeds_qr_verification_images() -> None:
    src_pdf = _build_pdf(["Master Services Agreement Approval Copy"])
    signed_art, meta = PDFFormsAndSignService.sign_pdf_simple(
        src_pdf,
        signer_name="Priya Raman",
        signer_email="priya@example.com",
        reason="Final sign-off",
        add_audit_page=True,
    )

    assert meta["signature_mode"] == "visual_simple_esign_with_sha256_certificate"
    assert meta["page_count"] == 2
    reader = pypdf.PdfReader(io.BytesIO(signed_art.data))
    assert len(reader.pages) == 2
    assert len(reader.pages[0].images) >= 1
    assert len(reader.pages[1].images) >= 1


async def test_celery_worker_dispatcher_eager_execution_and_config_guard() -> None:
    unconfigured = CeleryWorkerDispatcher(broker_url="")
    sample_pdf = _build_pdf(["Celery eager PII test: user@example.com"])

    with pytest.raises(ConfigurationError):
        await unconfigured.run_task(
            WorkerTaskRequest(
                operation="inspect_pii",
                input_blobs=[sample_pdf],
                parameters={},
                max_upload_bytes=10 * 1024 * 1024,
                max_pdf_pages=50,
                max_merge_files=10,
                timeout_seconds=15,
            )
        )

    eager = CeleryWorkerDispatcher(always_eager=True)
    res = await eager.run_task(
        WorkerTaskRequest(
            operation="inspect_pii",
            input_blobs=[sample_pdf],
            parameters={},
            max_upload_bytes=10 * 1024 * 1024,
            max_pdf_pages=50,
            max_merge_files=10,
            timeout_seconds=15,
        )
    )
    assert res.status == "ok"
    assert res.inspection is not None
    assert "user@example.com" in res.inspection["categories"]["emails"]

    fix_res = await eager.run_task(
        WorkerTaskRequest(
            operation="auto_fix_health",
            input_blobs=[_build_pdf(["Warm worker auto-fix"], with_js=True)],
            parameters={"target_page_size": "letter", "output_filename": "clean.pdf"},
            max_upload_bytes=10 * 1024 * 1024,
            max_pdf_pages=50,
            max_merge_files=10,
            timeout_seconds=15,
        )
    )
    assert fix_res.status == "ok"
    assert len(fix_res.artifacts) == 1
    assert fix_res.artifacts[0].data.startswith(b"%PDF-")
