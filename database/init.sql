-- One-time PostgreSQL bootstrap script for a target database ("PDF" or "PDF_test").
-- Execute via psql with explicit password variables:
--   psql -h localhost -p 5433 -U postgres -d PDF \
--     -v migrator_password="<SECRET>" -v app_password="<SECRET>" -f database/init.sql
--
-- NEVER hardcode passwords in this file.

\set ON_ERROR_STOP on

SELECT format(
    $sql$
    DO $do$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pdf_platform_migrator') THEN
            CREATE ROLE pdf_platform_migrator LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE;
        ELSE
            ALTER ROLE pdf_platform_migrator WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pdf_platform_app') THEN
            CREATE ROLE pdf_platform_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE;
        ELSE
            ALTER ROLE pdf_platform_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE;
        END IF;
    END
    $do$;
    $sql$,
    :'migrator_password',
    :'migrator_password',
    :'app_password',
    :'app_password'
) AS role_ddl \gexec

-- Ensure database connection privileges
SELECT format('GRANT CONNECT ON DATABASE %I TO pdf_platform_migrator;', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO pdf_platform_app;', current_database()) \gexec

-- Restrict public schema usage
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Dedicated application schema owned by migrator role
CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION pdf_platform_migrator;
GRANT USAGE ON SCHEMA app TO pdf_platform_app;

-- Default privileges for objects created by pdf_platform_migrator in schema app
ALTER DEFAULT PRIVILEGES FOR ROLE pdf_platform_migrator IN SCHEMA app
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO pdf_platform_app;
ALTER DEFAULT PRIVILEGES FOR ROLE pdf_platform_migrator IN SCHEMA app
    GRANT USAGE, SELECT ON SEQUENCES TO pdf_platform_app;
