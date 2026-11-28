"""Shared workspace role hierarchy and authorization helper primitives."""

from enum import StrEnum


class OrganisationRole(StrEnum):
    """Valid roles within an organisation workspace."""

    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"
    VIEWER = "viewer"


_ROLE_RANK: dict[OrganisationRole, int] = {
    OrganisationRole.VIEWER: 10,
    OrganisationRole.MEMBER: 20,
    OrganisationRole.ADMIN: 30,
    OrganisationRole.OWNER: 40,
}


def has_minimum_role(
    actual_role: OrganisationRole,
    minimum_role: OrganisationRole,
) -> bool:
    """Return True if actual_role meets or exceeds minimum_role privilege."""
    return _ROLE_RANK[actual_role] >= _ROLE_RANK[minimum_role]
