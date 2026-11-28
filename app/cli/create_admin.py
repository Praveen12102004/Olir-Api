"""CLI command to securely bootstrap or rotate a local platform administrator.

Usage:
    $env:ADMIN_PASSWORD = "<strong-password>"
    python -m app.cli.create_admin --username admin --email admin@example.com
"""

import argparse
import asyncio
import getpass
import os
import re

from app.core.config import get_settings
from app.core.constants import MAX_USERNAME_LENGTH, MIN_USERNAME_LENGTH
from app.core.database import DatabaseManager
from app.core.security import hash_password
from app.modules.audit.constants import AUDIT_ACTION_ADMIN_BOOTSTRAPPED
from app.modules.audit.service import AuditService
from app.modules.auth.repository import AuthRepository
from app.modules.organisations.service import OrganisationService
from app.modules.users.constants import PlatformRole
from app.modules.users.service import UserService
from app.shared.utilities.datetime_utils import utc_now

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


async def bootstrap_admin_account(
    *,
    username: str,
    email: str,
    display_name: str,
    password: str,
) -> str:
    """Create or promote a platform administrator with salted/peppered PBKDF2-SHA256 hash."""
    clean_username = username.strip()
    if (
        len(clean_username) < MIN_USERNAME_LENGTH
        or len(clean_username) > MAX_USERNAME_LENGTH
        or not _USERNAME_RE.match(clean_username)
    ):
        raise ValueError("Invalid username format.")
    if len(password) < 8:
        raise ValueError("Admin password must be at least 8 characters long.")

    settings = get_settings()
    db_manager = DatabaseManager.from_settings(settings)
    now = utc_now()
    password_hash = hash_password(
        password,
        pepper=settings.password_pepper.get_secret_value(),
    )

    try:
        async with db_manager.session_factory() as session:
            audit = AuditService()
            users = UserService(audit_service=audit)
            orgs = OrganisationService()
            auth_repo = AuthRepository(session)

            existing = await users.get_active_user_by_normalized_email(session, email)
            if existing is None:
                user = await users.create_user_for_signup(
                    session,
                    email=email,
                    name=display_name,
                    given_name=display_name,
                    family_name=None,
                    avatar_url=None,
                    locale="en-IN",
                    email_verified=True,
                    login_at=now,
                    platform_role=PlatformRole.ADMIN.value,
                )
            else:
                user = existing
                await users.ensure_admin_role(session, user_id=user.id)

            existing_orgs = await orgs.list_user_organisations(session, user_id=user.id)
            if existing_orgs.total == 0:
                await orgs.create_personal_organisation(
                    session,
                    user_id=user.id,
                    display_name=user.display_name,
                    joined_at=now,
                )

            await auth_repo.upsert_credential(
                user_id=user.id,
                username=clean_username,
                username_normalized=clean_username.lower(),
                password_hash=password_hash,
                updated_at=now,
            )
            await audit.record_event(
                session,
                actor_user_id=user.id,
                action=AUDIT_ACTION_ADMIN_BOOTSTRAPPED,
                resource_type="user",
                resource_id=user.id,
                metadata={"username": clean_username.lower()},
            )
            await session.commit()
            return str(user.id)
    finally:
        await db_manager.dispose()


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bootstrap PDF OLIR administrator account")
    parser.add_argument("--username", required=True, help="Admin username")
    parser.add_argument("--email", required=True, help="Admin email address")
    parser.add_argument("--display-name", default=None, help="Admin display name")
    parser.add_argument(
        "--password-env",
        default="ADMIN_PASSWORD",
        help="Environment variable holding admin password (prompts interactively if unset)",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    password = os.environ.get(args.password_env)
    if not password:
        password = getpass.getpass("Admin password: ")
    display_name = args.display_name or args.username
    user_id = asyncio.run(
        bootstrap_admin_account(
            username=args.username,
            email=args.email,
            display_name=display_name,
            password=password,
        )
    )
    print(f"Bootstrapped admin account successfully (user_id={user_id}).")


if __name__ == "__main__":
    main()
