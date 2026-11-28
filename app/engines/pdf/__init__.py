"""Reusable PDF inspection, validation, rendering, manipulation, merge, split, and routing.

Uses PEP 562 lazy attribute loading so isolated child worker processes only import
the engines required for the active PDF operation.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.engines.pdf.capabilities import (
        CAPABILITY_REGISTRY,
        ExecutionMode,
        PrivacyPreference,
        ProcessingRouteDecision,
        ToolCapabilitySpec,
        evaluate_processing_route,
        get_tool_capability,
    )
    from app.engines.pdf.compare_and_qa import PDFCompareAndQAService
    from app.engines.pdf.convert_ops import PDFConvertService, validate_safe_public_url
    from app.engines.pdf.forms_and_sign import PDFFormsAndSignService
    from app.engines.pdf.inspection import (
        PageBoxInfo,
        PDFInspectionResult,
        PDFInspectionService,
        PDFMetadataService,
        PDFValidationService,
    )
    from app.engines.pdf.operations import (
        GeneratedArtifact,
        PDFMergeService,
        PDFPageService,
        PDFSplitService,
        PDFVerificationResult,
        PDFVerificationService,
        parse_page_ranges,
    )
    from app.engines.pdf.optimize_repair import PDFOptimizeService
    from app.engines.pdf.rendering import PDFRenderingService
    from app.engines.pdf.security_ops import PDFSecurityService

_LAZY_EXPORTS: dict[str, str] = {
    "CAPABILITY_REGISTRY": "app.engines.pdf.capabilities",
    "ExecutionMode": "app.engines.pdf.capabilities",
    "PrivacyPreference": "app.engines.pdf.capabilities",
    "ProcessingRouteDecision": "app.engines.pdf.capabilities",
    "ToolCapabilitySpec": "app.engines.pdf.capabilities",
    "evaluate_processing_route": "app.engines.pdf.capabilities",
    "get_tool_capability": "app.engines.pdf.capabilities",
    "PDFCompareAndQAService": "app.engines.pdf.compare_and_qa",
    "PDFConvertService": "app.engines.pdf.convert_ops",
    "validate_safe_public_url": "app.engines.pdf.convert_ops",
    "PDFFormsAndSignService": "app.engines.pdf.forms_and_sign",
    "PageBoxInfo": "app.engines.pdf.inspection",
    "PDFInspectionResult": "app.engines.pdf.inspection",
    "PDFInspectionService": "app.engines.pdf.inspection",
    "PDFMetadataService": "app.engines.pdf.inspection",
    "PDFValidationService": "app.engines.pdf.inspection",
    "GeneratedArtifact": "app.engines.pdf.operations",
    "PDFMergeService": "app.engines.pdf.operations",
    "PDFPageService": "app.engines.pdf.operations",
    "PDFSplitService": "app.engines.pdf.operations",
    "PDFVerificationResult": "app.engines.pdf.operations",
    "PDFVerificationService": "app.engines.pdf.operations",
    "parse_page_ranges": "app.engines.pdf.operations",
    "PDFOptimizeService": "app.engines.pdf.optimize_repair",
    "PDFRenderingService": "app.engines.pdf.rendering",
    "PDFSecurityService": "app.engines.pdf.security_ops",
}


def __getattr__(name: str) -> Any:
    module_path = _LAZY_EXPORTS.get(name)
    if module_path is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = import_module(module_path)
    value = getattr(mod, name)
    globals()[name] = value
    return value


__all__ = [
    "CAPABILITY_REGISTRY",
    "ExecutionMode",
    "GeneratedArtifact",
    "PDFCompareAndQAService",
    "PDFConvertService",
    "PDFFormsAndSignService",
    "PDFInspectionResult",
    "PDFInspectionService",
    "PDFMergeService",
    "PDFMetadataService",
    "PDFOptimizeService",
    "PDFPageService",
    "PDFRenderingService",
    "PDFSecurityService",
    "PDFSplitService",
    "PDFValidationService",
    "PDFVerificationResult",
    "PDFVerificationService",
    "PageBoxInfo",
    "PrivacyPreference",
    "ProcessingRouteDecision",
    "ToolCapabilitySpec",
    "evaluate_processing_route",
    "get_tool_capability",
    "parse_page_ranges",
    "validate_safe_public_url",
]
