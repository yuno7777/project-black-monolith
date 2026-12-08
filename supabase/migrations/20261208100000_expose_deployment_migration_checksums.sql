-- Migration identifiers and checksums describe the installed release.
-- The application has no permission to modify the migration ledger.
grant select (version, checksum) on monolith.schema_migrations to monolith_app;
