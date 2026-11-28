"""Top-level API and operational health router assembly."""

from fastapi import APIRouter, Request, Response, status

from app.core.constants import API_V1_PREFIX
from app.core.database import DatabaseManager
from app.modules.administration.router import router as administration_router
from app.modules.advertising.router import router as advertising_router
from app.modules.api_keys.router import router as api_keys_router
from app.modules.auth.router import router as auth_router
from app.modules.documents.router import router as documents_router
from app.modules.leads.router import router as leads_router
from app.modules.organisations.router import router as organisations_router
from app.modules.pdf_organize.router import router as pdf_organize_router
from app.modules.pdf_tools.router import router as pdf_tools_router
from app.modules.processing.router import router as processing_router
from app.modules.reviews.router import router as reviews_router
from app.modules.scanner.router import router as scanner_router
from app.modules.shares.router import router as shares_router
from app.modules.users.router import router as users_router
from app.modules.workflows.router import router as workflows_router
from app.shared.responses import HealthLiveResponse, HealthReadyResponse

root_router = APIRouter()
api_v1_router = APIRouter(prefix=API_V1_PREFIX)

api_v1_router.include_router(auth_router)
api_v1_router.include_router(users_router)
api_v1_router.include_router(organisations_router)
api_v1_router.include_router(documents_router)
api_v1_router.include_router(processing_router)
api_v1_router.include_router(pdf_organize_router)
api_v1_router.include_router(pdf_tools_router)
api_v1_router.include_router(reviews_router)
api_v1_router.include_router(leads_router)
api_v1_router.include_router(shares_router)
api_v1_router.include_router(scanner_router)
api_v1_router.include_router(advertising_router)
api_v1_router.include_router(api_keys_router)
api_v1_router.include_router(workflows_router)
api_v1_router.include_router(administration_router)


@root_router.get(
    "/health/live",
    response_model=HealthLiveResponse,
    tags=["Health"],
    summary="Process liveness probe",
)
async def health_live() -> HealthLiveResponse:
    """Return 200 when the ASGI process event loop is responsive."""
    return HealthLiveResponse(status="ok")


@root_router.get(
    "/health/ready",
    response_model=HealthReadyResponse,
    tags=["Health"],
    summary="Application readiness probe",
)
async def health_ready(request: Request, response: Response) -> HealthReadyResponse:
    """Verify PostgreSQL connectivity before accepting live traffic."""
    db_manager: DatabaseManager = request.app.state.db_manager
    db_ok = await db_manager.check_readiness()
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthReadyResponse(
            status="not_ready",
            checks={"database": "unavailable"},
        )
    return HealthReadyResponse(
        status="ready",
        checks={"database": "ok"},
    )


root_router.include_router(api_v1_router)
