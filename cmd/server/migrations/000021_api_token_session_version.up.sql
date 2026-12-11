-- API tokens record the owner's credential version at creation, so a password
-- or authenticator reset (which bumps admins.session_version) revokes them.
-- Existing tokens are bound to the owner's current version and stay valid
-- until the next reset.
ALTER TABLE api_tokens ADD COLUMN session_version INT NOT NULL DEFAULT 0;
UPDATE api_tokens t SET session_version = a.session_version FROM admins a WHERE a.username = t.username;
