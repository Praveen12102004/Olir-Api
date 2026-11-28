# Database Bootstrap Scripts

PostgreSQL schema migrations are managed strictly via Alembic (`migrations/`).

The SQL script in this directory (`init.sql`) is used **only** for one-time server provisioning of:
1. Least-privilege roles (`pdf_platform_migrator` and `pdf_platform_app`).
2. Dedicated `app` schema inside `"PDF"` and `"PDF_test"`.
3. Default privileges restricting runtime role `pdf_platform_app` to DML only (and append-only `SELECT, INSERT` enforced on audit ledger tables by migrations).

## Usage

```powershell
psql -h localhost -p 5433 -U postgres -d PDF -v migrator_password="<STRONG_MIGRATOR_PASSWORD>" -v app_password="<STRONG_APP_PASSWORD>" -f database/init.sql
```
