-- The database user the authorization server connects as. It owns nothing and may only read the registrations. Run it
-- once, after the migrations, as the user that owns the tables; then give it a password (`\password` in psql).
--
-- The timeouts are starting values, not measured ones: every query of the repositories finds one row by a key.

CREATE ROLE authorization_server LOGIN;

-- target_domain itself is only read through the view, which uses the rights of the view's owner.
GRANT SELECT ON registered_client, trusted_domain, named_target_domain, target_domain_resource, target_domain_audience
  TO authorization_server;

ALTER ROLE authorization_server SET statement_timeout = '5s';
ALTER ROLE authorization_server SET lock_timeout = '2s';
ALTER ROLE authorization_server SET idle_in_transaction_session_timeout = '10s';
