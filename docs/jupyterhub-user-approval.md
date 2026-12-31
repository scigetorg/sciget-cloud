# JupyterHub user approval

Neurodesk Play can keep GitHub as its identity provider while requiring an
administrator decision before a new user can start a server or authorize
external JupyterHub OAuth2 services (such as WEBKNOSSOS). Authentication and
authorization are deliberately separate: an unapproved GitHub user can sign in
and submit a request, but both the spawn hook and `/hub/api/oauth2/authorize`
refuse access until approved.

## User and administrator flow

1. The user signs in with GitHub and is sent to `/hub/signup`.
2. The form records a contact email, university or organisation, intended use,
   request IP address, and a city/region/country estimate.
3. The request is saved before an email is attempted. Email failure therefore
   does not lose the application; it remains visible at `/hub/approval`.
4. The administrator email contains Approve, Reject, and Ban links. Each link
   is HMAC-signed, expires after `tokenTtlSeconds`, is bound to one application
   revision, and can be used once. The link opens a confirmation page and the
   actual decision is an XSRF-protected POST by a logged-in Hub administrator.
   Revisiting a consumed link returns the administrator to `/hub/approval`
   without applying the decision again.
5. Approval takes effect at the next spawn without a Hub restart. A ban also
   stops active servers and invalidates Hub browser sessions, API tokens, and
   OAuth codes immediately. The Hub user record and home PVC are not deleted.
6. Deleting a non-banned user in the JupyterHub admin panel or API revokes the
   approval and clears the saved request details. On their next GitHub login,
   the user must submit a new request. A durable ban is never cleared by Hub
   user deletion.

Administrators can also approve, reject, ban, or unban accounts directly from
`/hub/approval`. An approval unban never overrides `Authenticator.blocked_users`;
the configured block list and approval database are independent controls.
The administrator page separates submitted or decided applications from GitHub
identities that signed in without submitting the request form. The latter do
not trigger an administrator email, but remain visible so an administrator can
ban them if necessary.

## Configuration

The feature is controlled by `userApproval` in `config/config.yaml` and its
mirror under `charts/apps/config/`. It is disabled on the default/main
environment and should be enabled on public Play branches.

```yaml
userApproval:
  enabled: true
  moduleRevision: "10"
  aafLoginEnabled: true
  siteName: Neurodesk Play Australia
  adminPageSize: 25
  adminEmail: "" # Empty means the organisation email.
  databasePath: /srv/jupyterhub/user-approval.sqlite3
  grandfatherExistingUsers: true
  notificationCooldownSeconds: 3600
  tokenTtlSeconds: 604800
  smtpHost: smtp.gmail.com
  smtpPort: 587
  geoIpUrl: "https://ipwho.is/{ip}"
  geoIpTimeoutSeconds: 5
  trustedProxyCidrs:
    - 172.16.0.0/13
    - 172.24.0.0/13
    - 10.0.0.0/24
    - 127.0.0.0/8
    - ::1/128
```

`moduleRevision` is an operator-controlled rollout marker. Increment it when
changing the mounted approval Python modules so the Hub Deployment restarts
and loads the new code.

The administrator page loads at most `adminPageSize` accounts at once and
keeps pending requests first. The value is capped at 100.

The SMTP password continues to use `smtp_password`. The HMAC signing key is
the SOPS-encrypted `approval_token_secret`; add or rotate it only with
`scripts/edit_secret.sh`. A token secret must contain at least 32 characters.

## Existing-user migration

On the first enabled startup, `grandfatherExistingUsers: true` seeds every
existing, non-blocked GitHub user in the durable Hub database as approved.
When `aafLoginEnabled` is true, AAF users keep their existing access separately
and are not added to the GitHub approval store. This prevents a rollout from
locking out existing users. A migration marker makes the seed run exactly once;
existing approval records are never overwritten. Review the Hub log for the
grandfathered count.

To require existing users to apply too, set `grandfatherExistingUsers: false`
before the first enabled startup. Changing it later does not erase decisions.

## IP address and rough location

The Hub accepts `X-Forwarded-For` only when the immediate peer is inside
`trustedProxyCidrs`. It walks the forwarding chain from right to left and uses
the first address outside the trusted proxy networks, so a client-supplied
leftmost value cannot override the ingress-derived client address. Keep the
trusted CIDRs limited to the actual cluster proxy networks.

For a public IP, the default configuration sends the IP to `ipwho.is` and
stores only city, region, country, country code, and provider name. Coordinates
are neither requested nor retained. GeoIP is approximate and may be wrong. A
lookup timeout or provider failure does not block the request; the location is
recorded as unavailable. Set `geoIpUrl: ""` to disable the external lookup
while retaining the request IP.

IP addresses and request details are personal data. Disclose this collection
to users, restrict `/hub/approval` to Hub administrators, and apply the
organisation's retention/deletion policy to the approval database and backups.

## Persistence, backup, and recovery

Approval state is a SQLite database on the existing Hub database PVC. It uses
transactions, write-ahead logging, application revisions, and an append-only
decision audit table. This is restart-durable but inherits the availability and
failure domain of the Hub PVC (`local-path` in the current chart). Back up all
of these files together while the Hub is stopped or by using a SQLite-aware
backup:

- `/srv/jupyterhub/user-approval.sqlite3`
- `/srv/jupyterhub/user-approval.sqlite3-wal` (when present)
- `/srv/jupyterhub/user-approval.sqlite3-shm` (when present)

If the approval database is unavailable or corrupt, login/spawn checks fail
closed and the Hub logs the database error. Restore the database or disable the
feature through GitOps. Restoring the approval database also preserves the
one-time existing-user migration marker.

## Operational checks

After enabling the feature:

```bash
kubectl -n jupyter logs deploy/hub | grep 'Neurodesk Play user approval'
kubectl -n jupyter exec deploy/hub -- test -s /srv/jupyterhub/user-approval.sqlite3
```

Then use a non-admin GitHub test account to confirm that `/hub/signup` is
reachable and a direct spawn is refused. Confirm the administrator email shows
the same IP and coarse location as `/hub/approval`, approve the request, and
verify that the account can spawn without another Hub rollout.

For a ban test, verify the server is stopped and the session is invalidated,
then confirm the user's home PVC still exists. For approval-revocation testing,
delete only the Hub user record from the admin panel and confirm the next login
opens a blank signup request; never delete the user's home PVC.

## Australia uses AAF and GitHub together

The login page offers AAF and GitHub. Existing AAF login and callback URLs
(`/hub/oauth_login` and `/hub/oauth_callback`), email-based AAF usernames (and
legacy `aaf_` usernames), administrators, WEBKNOSSOS SSO login, and home volumes
are preserved. AAF users continue to start servers without submitting a GitHub
approval request.

GitHub uses `/hub/github/oauth_callback`, a separate OAuth app, and credentials
under `GitHubOAuth`. Keep existing AAF credentials under `OAuth` unchanged.
Use `scripts/edit_secret.sh` to add `GitHubOAuth.client_secret`; the public
`GitHubOAuth.client_id` lives in `config/server.yaml`. GitHub administrators
are configured separately with `githubAdmins` in `config/org.yaml`.

A GitHub identity has its own Hub account and home. GitHub cannot claim an AAF
username (containing `@` or starting with `aaf_`) or an ORCID username
(starting with `orcid_`), and AAF identities must return an email address. Never
attach an AAF home to a GitHub or ORCID identity without verifying both
identities with the owner.

## Opt-in ORCID login

Clusters can also enable **ORCID** alongside AAF and GitHub via `ORCIDOAuth`
(disabled by default). ORCID accounts authenticate under the reserved
`orcid_<0000-0000-0000-000x>` namespace, are tracked in the approval database by
`(provider, provider_user_id)` alongside existing `github_id` rows (migrated
automatically and idempotently on startup), and require explicit administrator
approval before spawning servers or authorizing downstream OAuth2 services. See
[docs/orcid-auth.md](orcid-auth.md) for setup details.
