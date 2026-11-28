"""Central ORM model imports for Alembic metadata discovery."""


def import_all_models() -> None:
    """Import every module's ORM models so Base.metadata registers all tables."""
    from app.modules.administration.models import (  # noqa: F401
        PlatformControl,
        PlatformFeature,
        RevenueEntry,
    )
    from app.modules.advertising.models import (  # noqa: F401
        AdCampaign,
        AdClick,
        AdCreative,
        AdImpression,
        Advertiser,
    )
    from app.modules.api_keys.models import PartnerApiKey  # noqa: F401
    from app.modules.audit.models import AuditLog  # noqa: F401
    from app.modules.auth.models import UserCredential, UserIdentity, UserSession  # noqa: F401
    from app.modules.documents.models import (  # noqa: F401
        Document,
        DocumentAccessLog,
        DocumentMetadata,
        DocumentVersion,
    )
    from app.modules.leads.models import LeadInquiry  # noqa: F401
    from app.modules.organisations.models import (  # noqa: F401
        Organisation,
        OrganisationMember,
    )
    from app.modules.processing.models import (  # noqa: F401
        ProcessingError,
        ProcessingJob,
        ProcessingJobEvent,
        ProcessingOutput,
    )
    from app.modules.reviews.models import Review  # noqa: F401
    from app.modules.scanner.models import ScannerRoom  # noqa: F401
    from app.modules.shares.models import EphemeralShare  # noqa: F401
    from app.modules.users.models import User, UserPreference  # noqa: F401
    from app.modules.workflows.models import WorkflowTemplate  # noqa: F401
