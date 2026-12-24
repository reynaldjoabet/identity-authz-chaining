-- The registrations of an authorization server: its clients, the domains B they may chain to, and the domains A it
-- trusts. The checks that the in-memory repositories make at startup are constraints here.
--
-- Text is compared exactly: case, spaces and a slash at the end all count. An array column that is NULL sets no limit;
-- an empty one allows nothing.

CREATE TABLE registered_client (
  client_id       text PRIMARY KEY,
  secret_sha256   text CHECK (secret_sha256 ~ '^[0-9a-f]{64}$'),
  allow_post      boolean NOT NULL DEFAULT false,
  jwks            jsonb,
  jwks_uri        text,
  issuer_metadata text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  disabled_at     timestamptz,
  CONSTRAINT one_credential CHECK (num_nonnulls(secret_sha256, jwks, jwks_uri, issuer_metadata) = 1)
);

CREATE TABLE target_domain (
  id                      text PRIMARY KEY,
  issuer                  text NOT NULL,
  audience_token_endpoint text,
  allowed_clients         text[],
  scopes                  text[],
  forward_claims          text[] NOT NULL DEFAULT '{}'
);

-- The names a token exchange request may use for a domain. Primary keys, so that a name means one domain.
CREATE TABLE target_domain_resource (
  resource  text PRIMARY KEY,
  domain_id text NOT NULL REFERENCES target_domain ON DELETE CASCADE
);
CREATE INDEX ON target_domain_resource (domain_id);

CREATE TABLE target_domain_audience (
  audience  text PRIMARY KEY,
  domain_id text NOT NULL REFERENCES target_domain ON DELETE CASCADE
);
CREATE INDEX ON target_domain_audience (domain_id);

-- A domain with no name could never be asked for. Checked at commit, since the names are inserted after the domain.
--
-- The check locks the domain first. Without that, two transactions that each remove one of its last two names both still
-- see the other's name, and both pass. This holds in READ COMMITTED, the default: there the queries after the lock see
-- what the other transaction committed. Whoever changes names therefore needs the UPDATE right on target_domain.
CREATE FUNCTION target_domain_has_a_name() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  checked text := CASE TG_TABLE_NAME WHEN 'target_domain' THEN to_jsonb(NEW) ->> 'id' ELSE to_jsonb(OLD) ->> 'domain_id' END;
BEGIN
  PERFORM FROM target_domain WHERE id = checked FOR NO KEY UPDATE;
  IF EXISTS (SELECT FROM target_domain WHERE id = checked)
    AND NOT EXISTS (SELECT FROM target_domain_resource WHERE domain_id = checked)
    AND NOT EXISTS (SELECT FROM target_domain_audience WHERE domain_id = checked)
  THEN
    RAISE EXCEPTION 'target domain % has no resource or audience', checked USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END $$;

CREATE CONSTRAINT TRIGGER has_a_name AFTER INSERT ON target_domain
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION target_domain_has_a_name();
CREATE CONSTRAINT TRIGGER has_a_name AFTER UPDATE OR DELETE ON target_domain_resource
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION target_domain_has_a_name();
CREATE CONSTRAINT TRIGGER has_a_name AFTER UPDATE OR DELETE ON target_domain_audience
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION target_domain_has_a_name();

-- A domain with all its names, so that one query reads it whole.
CREATE VIEW named_target_domain AS
SELECT
  d.*,
  ARRAY(SELECT r.resource FROM target_domain_resource r WHERE r.domain_id = d.id) AS resources,
  ARRAY(SELECT a.audience FROM target_domain_audience a WHERE a.domain_id = d.id) AS audiences
FROM target_domain d;

CREATE TABLE trusted_domain (
  id              text PRIMARY KEY,
  issuer          text NOT NULL UNIQUE,
  jwks            jsonb,
  jwks_uri        text,
  issuer_metadata text,
  jwt_type        text,
  scopes          text[],
  resources       text[],
  copy_claims     text[] NOT NULL DEFAULT '{}',
  CONSTRAINT one_key_source CHECK (num_nonnulls(jwks, jwks_uri, issuer_metadata) = 1)
);
