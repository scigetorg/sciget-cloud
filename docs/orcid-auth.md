# Opt-in ORCID OAuth2 / OpenID Connect Authentication

SciGet Cloud supports **ORCID** as an opt-in login identity alongside AAF and
GitHub. ORCID is **disabled by default** (fail-closed) and follows the same
explicit administrator approval model as GitHub.

## Security Model & Identity Namespace

- **Separate identity, never merged:** An ORCID login creates a distinct
  JupyterHub account under the reserved username namespace
  `orcid_<0000-0000-0000-000x>` (checksum `X` normalized to lowercase `x` in
  usernames; canonical uppercase `X` stored in `provider_user_id` and OIDC
  `sub`).
- **Namespace isolation:** AAF and GitHub authenticators reject `orcid_*`
  usernames, and ORCID never accepts email-based usernames or infers
  institutional affiliation. ORCID accounts are never auto-merged with AAF or
  GitHub accounts by email.
- **Mandatory administrator approval:** ORCID **requires**
  `userApproval.enabled: true` (enforced fail-closed in both Helm templates and
  JupyterHub startup). ORCID accounts are never grandfathered and are gated
  identically to GitHub accounts on both server spawn (`/hub/spawn`) and
  external OAuth2 authorization (`/hub/api/oauth2/authorize`). Approvals,
  rejections, bans, unbans, and Hub user deletions are tracked in SQLite by
  `(provider, provider_user_id)`.
- **Strict identifier & token validation:** ORCID iDs are validated as ASCII
  digits with the official ISO 7064 MOD 11-2 check digit, TLS certificate
  verification is unconditionally enforced (`validate_server_cert=True`),
  credentials are strictly isolated from shared `OAUTH_*` environment defaults,
  and OIDC `id_token` `iss`, single-client `aud`, `azp`, and `exp` claims are
  verified.
- **Minimal OAuth2/OIDC scopes:** Only `openid` (default) and/or
  `/authenticate` are permitted. Overbroad ORCID scopes such as `/read-limited`
  are rejected at both Helm template time and Hub runtime.
- **Dedicated routes & state cookie:** ORCID uses `/hub/orcid/oauth_login`,
  `/hub/orcid/oauth_callback`, and an isolated `Secure; HttpOnly; SameSite=Lax`
  cookie (`orcid-oauth-state`).

## Configuration

### 1. Register an ORCID OAuth Application

Register a Public API (or Member API) OAuth client at
[ORCID Developer Tools](https://orcid.org/developer-tools) (or
[ORCID Sandbox](https://sandbox.orcid.org/developer-tools) for testing) with
redirect URI:

```text
https://<your-hub-domain>/hub/orcid/oauth_callback
```

### 2. Enable Public Non-Secret Settings in Fleet Config

Ensure `userApproval.enabled: true` is configured, then add `ORCIDOAuth` in
your private fleet repository's `config/server.yaml` (never commit
`client_secret` here):

```yaml
userApproval:
  enabled: true

ORCIDOAuth:
  enabled: true
  client_id: "APP-XXXXXXXXXXXXXXXX"
  # Optional; defaults to ["openid"]. Only "openid" and "/authenticate" are allowed.
  scope:
    - openid
  # Optional overrides for ORCID Sandbox testing (all URLs must be https://):
  # expected_issuer: "https://sandbox.orcid.org"
  # authorize_url: "https://sandbox.orcid.org/oauth/authorize"
  # token_url: "https://sandbox.orcid.org/oauth/token"
  # userdata_url: "https://sandbox.orcid.org/oauth/userinfo"
```

`charts/apps/templates/jupyter.yml` validates scalar types for the allowlisted
non-secret keys (`client_id`, `authorize_url`, `token_url`, `userdata_url`,
`expected_issuer`, `scope`) and never renders `client_secret` or nested objects
into the ArgoCD `Application` CR.

### 3. Add the Encrypted `client_secret` via SOPS

Store the ORCID client secret in your fleet repository's SOPS-encrypted
`secrets/jupyter.yaml`:

```yaml
jupyterhub:
  hub:
    config:
      ORCIDOAuthenticator:
        client_secret: "<orcid-client-secret>"
```

### 4. Optional ORCID Administrators

Add ORCID Hub administrators in `config/org.yaml` using the normalized
`orcid_<id>` format (ASCII digits with a valid ISO 7064 MOD 11-2 check digit):

```yaml
orcidAdmins:
  - orcid_0000-0002-1825-0097
```

## Downstream SSO Bridges (WEBKNOSSOS & OpenMetadata)

When `jupyterhubAuth.usernameEmailDomain` is configured on WEBKNOSSOS or
OpenMetadata:

- `orcid_<0000-0000-0000-000x>` resolves to:
  - `sub`: `orcid:<0000-0000-0000-000X>`
  - synthetic email: `orcid_<0000-0000-0000-000x>@<usernameEmailDomain>`
  - `email_verified`: `false` (only verified institutional AAF emails assert
    `email_verified: true`)
- Because GitHub usernames cannot contain underscores (`_`) and direct emails in
  `<usernameEmailDomain>` are rejected, ORCID synthetic addresses cannot collide
  with GitHub accounts or AAF institutional emails and cannot escalate to
  configured institutional admin emails.
- If `usernameEmailDomain` is unset, non-email accounts (both GitHub and ORCID)
  fail closed with HTTP 403.
