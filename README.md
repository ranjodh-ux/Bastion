# Database access governance prototype

Double-click `start.cmd` to start the server and open the browser. Keep its terminal open while using the app. Alternatively, run `python -u app.py` and open the address printed in the terminal. The server selects an available localhost port and records its current address in `data/server-url.txt`. Set the PORT environment variable only when you need a particular port.
If dependencies are missing, run `python -m pip install -r requirements.txt`.

The first visit opens account setup. Choose your own email and password of 12-128 characters. Once an account exists, setup closes and the sign-in form is displayed. After sign-in, the workspace shows access summaries and links to permission workflows.

SQLite stores the account in `data/app.db`. Startup uses CREATE TABLE IF NOT EXISTS and preserves existing records. The password is stored with salted scrypt hashing. Keep the database file to retain the account. Keep `data/session.key` to preserve existing signed sessions across server restarts. Treat both files as private.

The session uses an HttpOnly, SameSite=Lax cookie and expires after eight hours of inactivity. Reloading and reopening the browser preserve it while valid. Sign out ends the browser session without deleting the account. Browser password-manager autofill is supported by the form's autocomplete fields.

The app binds to localhost. The workspace includes authentication, access exploration, roles and groups, requests and approvals, timed grants, risk investigation and audit history. For deployment, configure HTTPS with Secure cookies, manage secrets and backups, and review account recovery and session revocation requirements.

The additional login_attempts table persists a five-attempt, five-minute limit per client IP. Forms include CSRF tokens, and database operations use bound SQL parameters.

## Permission workspace

The sidebar opens Overview, Permissions, Access requests, Approvals, Audit history, Admin management, and Login / register. Approval and admin management pages require an admin account. Users can view only their own requests, grants and audit events.

To demonstrate the full flow, keep an admin signed in in one browser and register a user in a private browser window. Submit a request as the user, approve or deny it as the admin, and inspect the user's permissions. Admins can also issue direct grants and revoke an active grant with a reason.

Permission levels follow the sample policy displayed in the UI. Durations are 15 minutes, 1 hour, 4 hours, and 24 hours. They start at approval or direct grant time. The active_access SQL view excludes grants at their deadline, including while the app is closed. On the next HTTP request, expired grants are marked and their expiry events are recorded using the deadline timestamp. Countdown labels update each second and refresh at expiry.

The existing admins table and saved credentials are preserved. New SQLite tables store registered users, database objects, requests, grants, and audit events. Administrators register database objects through Admin management. Fresh installations start with empty tables. Access changes represent governance records in this local prototype. Target-engine permission execution is simulated.

Animations include page entry and slide-in on scroll. Reduced-motion preferences disable these effects.

## Access explorer

Open Access explorer in the sidebar or follow a linked person/resource in the permission register. Administrators can select any registered user or catalogued database object. The By person view shows each object that the selected person can currently access. The By database object view shows each person with current access to the selected object. Click a result to explore the same permission from the other direction.

The directory can be searched by name, email, object or engine. Counts use unique person/object pairs. The detail view combines active direct and inherited grants for a pair using the sample policy ordering Read < Write < Manage. Expand grant sources to inspect individual grant IDs, approval sources, granting administrators and deadlines. The next expiry refers to the earliest supporting grant; the access is recalculated when it ends. The active_access view excludes expired and revoked grants. The shared SQL views resolve role and group inheritance before calculating the result.

User accounts can explore their own access only. The object view is scoped accordingly and labelled as personal access. Existing credentials, requests and grants are preserved.


## Roles, groups and effective access

Administrators can open Roles and groups to create a named role/group, assign users, connect nested memberships, grant timed shared permissions and remove memberships or shared grants. Each change requires a reason and produces an audit entry. These are database-access memberships; application administrator privileges continue to come from the account system.

For an example, create Support as a Group and Reporting as a Role. Add a registered person to Support, set Support to inherit from Reporting, and grant Reporting Read access to commerce.orders. The person and object explorer views show the resulting inherited access. Source details identify the role or group holding the grant. Expanded sources now show every current membership path from the person through groups and roles to the object permission.

The resolved_memberships recursive SQL view starts from user memberships and follows parent memberships. UNION deduplicates each person/principal pair, including when several paths reach one role. A database trigger rejects cyclic connections, and membership edges are replaced through remove/add operations. The access_sources view combines active direct grants with active inherited grants. The effective_permissions view calculates one current level for each person/object pair and supplies the next source-expiry time. The dashboard uses this shared calculation.

The sample policy is additive and uses Read < Write < Manage. Roles and groups both support shared grants and nesting. Memberships remain active until removed; all new permission grants have expiry deadlines. Engine-specific interpretation is available inside the explorer and grant/request forms. Effective access continues to use the documented simulated additive policy. Existing accounts, requests and direct grants are retained.


## Provenance, revocation impact and risk identification

Expand a source inside Access explorer to view its complete permission paths. A recursive path query retains all distinct paths, while the effective-access calculation continues to count each backing grant once. Direct grants and approved requests display their own paths. This works in both explorer directions and respects user visibility restrictions.

Preview remaining access from a direct-grant revocation control, preview affected people from a shared-grant control, or open the preview from an explorer source. The preview runs the same effective_permissions calculation before and after a hypothetical revocation within a SQLite savepoint. The hypothetical write is always rolled back. The preview identifies people who retain access, reduced permission levels, surviving sources and people who lose access. Confirming revocation is a separate audited POST action. Actual access is recalculated using the current database state at that time.

Risk Center is an admin-only sidebar destination. Record an assessment for a person/object pair using your sample scenario. Evidence includes days since database use, the needed permission level, reported individual/shared credentials and a supporting observation. Unknown values remain explicit. Assessments persist in SQLite and their changes are audited.

Risk flags use current direct and inherited effective access. Dormant access requires at least 90 days of recorded inactivity. Over-broad access exceeds the recorded expected level under the sample hierarchy. Reported shared credentials produce a sharing flag. Narratives are deterministic explanations of these rules and the supplied evidence. Sample severity labels are High for excessive access/sharing and Review for inactivity. This is a prototype policy choice. Findings recalculate after expiry, revocation and membership changes. Open a finding to investigate its evidence and permission paths, remediate it, and inspect persistent before/after records.


## Risk investigation, resolution and immediate revocation

Open Investigate and resolve on a Risk Center finding. The detail page shows its current rule outcome, evidence, full permission paths and active sources. Administrators can save notes, reduce a direct grant, revoke a direct grant immediately, or remove one of the person's contributing memberships. Membership removal recalculates access across all affected objects. The page also supports recording evidence of newly observed activity or verified individual credentials after the corresponding operational change.

Each action saves a timestamped before/after snapshot, current rule outcome, reviewer reason and linked audit event in one transaction. Snapshots include all active sources and the person's access across the estate. A finding remains open if another source still provides excessive access. Risk Center retains links to investigation records after the current finding clears. A later assessment can trigger the rule again; historical outcomes are labelled as last recorded outcomes.

Permissions and Roles and groups show a visible Revoke now control on active grants. It opens the overlap-impact preview and an immediate, reason-required confirmation. Waiting for the deadline is unnecessary. The original expiry remains in history. The underlying target database grants are simulated as required by the brief.

## Engine-specific interpretation

Engine explanations are embedded in Access explorer, approval cards, direct permission forms, user requests and shared-grant forms. They describe the sample Read/Write/Manage bundle, native privilege examples, scope prerequisites and evaluation caveats. PostgreSQL guidance covers ownership, schema prerequisites, membership settings and row-level security. SQL Server guidance distinguishes GRANT/DENY/REVOKE and permission scopes. MySQL guidance covers active roles, user/host identity and partial revokes. Unknown engines show unknown native evaluation.

The additive prototype calculation supports the sample workflow. Native evaluation requires inspecting the engine's actual settings and restrictions. Sources are linked in the UI and were checked against official documentation.

- PostgreSQL privileges https://www.postgresql.org/docs/current/ddl-priv.html
- PostgreSQL memberships https://www.postgresql.org/docs/current/role-membership.html
- PostgreSQL row security https://www.postgresql.org/docs/current/ddl-rowsecurity.html
- SQL Server permissions https://learn.microsoft.com/en-us/sql/relational-databases/security/permissions-database-engine?view=sql-server-ver17
- MySQL privileges https://dev.mysql.com/doc/refman/8.4/en/privileges-provided.html
- MySQL roles https://dev.mysql.com/doc/refman/8.4/en/roles.html
- MySQL account identities https://dev.mysql.com/doc/refman/8.4/en/account-names.html
- MySQL partial revokes https://dev.mysql.com/doc/refman/8.4/en/partial-revokes.html


## Source repository and local data

Install dependencies with `python -m pip install -r requirements.txt` and run `python app.py`. On Windows, `start.cmd` also opens the browser. The first run creates the data directory, SQLite database and session key, then asks you to create your own admin credentials. The application has been tested with Python 3.13.

The source repository excludes local accounts, password hashes, the session key, runtime logs and environment files through .gitignore. Keep your local data directory when updating the source. Use sample data when demonstrating the application.


## Fresh start

A fresh installation contains no accounts, registered database objects, permissions, memberships, requests, risk assessments or audit records. Startup creates the database schema and generates a new private session signing key. Create your first admin account, then register objects through Admin management and create user accounts to begin.

Runtime data lives in the ignored data directory. The public source repository contains the application and schema. Database contents and session signing keys are local runtime files.
