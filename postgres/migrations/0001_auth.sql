CREATE TABLE auth_accounts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email text NOT NULL,
    canonical_email text COLLATE "C" NOT NULL UNIQUE,
    password_hash text NOT NULL,
    credential_version bigint NOT NULL DEFAULT 1 CHECK (credential_version > 0)
);

CREATE TABLE auth_sessions (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    account_id bigint NOT NULL REFERENCES auth_accounts(id) ON DELETE CASCADE,
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);

CREATE INDEX auth_sessions_account_id_idx ON auth_sessions (account_id);

CREATE TABLE auth_rate_limits (
    operation text COLLATE "C" NOT NULL,
    dimension text COLLATE "C" NOT NULL CHECK (dimension IN ('email', 'source')),
    identifier text COLLATE "C" NOT NULL,
    window_ends_at timestamptz NOT NULL,
    attempts integer NOT NULL CHECK (attempts > 0),
    PRIMARY KEY (operation, dimension, identifier)
);
