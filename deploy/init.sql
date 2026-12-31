-- Runs only during postgres image initialization. The application is not a cluster administrator.
\set ON_ERROR_STOP on
SELECT format('CREATE ROLE dn7_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', pg_read_file('/run/secrets/pg-app')) \gexec
SELECT format('CREATE ROLE dn7_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', pg_read_file('/run/secrets/pg-backup')) \gexec

SELECT format('CREATE ROLE dn7_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L', pg_read_file('/run/secrets/pg-runtime')) \gexec
REVOKE ALL ON DATABASE dn7id FROM PUBLIC;
GRANT CONNECT ON DATABASE dn7id TO dn7_runtime;
GRANT CONNECT ON DATABASE dn7id TO dn7_app,dn7_backup;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO dn7_app;
GRANT USAGE ON SCHEMA public TO dn7_runtime,dn7_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE dn7_app IN SCHEMA public GRANT SELECT ON TABLES TO dn7_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE dn7_app IN SCHEMA public GRANT SELECT ON SEQUENCES TO dn7_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE dn7_app IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
