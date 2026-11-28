"""Organisations module constants."""

from enum import StrEnum


class OrganisationType(StrEnum):
    """Supported workspace types."""

    PERSONAL = "personal"
    BUSINESS = "business"


class OrganisationStatus(StrEnum):
    """Lifecycle status values for app.organisations."""

    ACTIVE = "active"
    SUSPENDED = "suspended"
    DELETED = "deleted"


class MembershipStatus(StrEnum):
    """Membership lifecycle states for app.organisation_members."""

    INVITED = "invited"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REMOVED = "removed"
