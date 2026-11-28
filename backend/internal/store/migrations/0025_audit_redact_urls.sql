-- SPDX-License-Identifier: AGPL-3.0-only

-- Older entries may contain URLs with credentials ("user:pass@") or tokens in the query
-- string: target URLs of HTTP checks, the extension catalog, LDAP and OIDC addresses.
-- New entries are redacted when written (store.RedactURL); this cleans up the existing ones.
-- Only the user info and everything from "?" or "#" on are removed, like the Go code does.

CREATE FUNCTION pg_temp.iw_redact_url(u TEXT) RETURNS TEXT LANGUAGE SQL IMMUTABLE AS $$
    SELECT CASE WHEN u ~ '^[A-Za-z][A-Za-z0-9+.-]*://' THEN
        regexp_replace(regexp_replace(u, '^([A-Za-z][A-Za-z0-9+.-]*://)[^/?#]*@', '\1'), '[?#].*$', '')
    ELSE u END
$$;

UPDATE audit_log SET details = jsonb_set(details, '{target}', to_jsonb(pg_temp.iw_redact_url(details->>'target')))
WHERE jsonb_typeof(details->'target') = 'string' AND details->>'target' <> pg_temp.iw_redact_url(details->>'target');

UPDATE audit_log SET details = jsonb_set(details, '{catalogUrl}', to_jsonb(pg_temp.iw_redact_url(details->>'catalogUrl')))
WHERE jsonb_typeof(details->'catalogUrl') = 'string' AND details->>'catalogUrl' <> pg_temp.iw_redact_url(details->>'catalogUrl');

UPDATE audit_log SET target = pg_temp.iw_redact_url(target)
WHERE target <> pg_temp.iw_redact_url(target);
