# Mesina Farms Unified Support v1.06.0

## Version 1.06.0 — Advanced Inbox (2026-12-19)

### Added
- Conversation priority management: Low, Normal, High and Urgent.
- Personal saved inbox views with per-user persistent filters.
- Bulk conversation actions for priority, status, assign-to-self and unassign.
- Live conversation viewing awareness warns agents when another agent is viewing the same thread.
- About page with current version and historical release notes.

### Changed
- Inbox cards show priority and conversation threads allow priority updates.
- Version 1.06.0 is displayed in the application header and package metadata.

### Database compatibility
- Runtime startup creates the `saved_inbox_views` table if it does not exist.
- Fresh installs also create the table through `db/init.sql`.
- Existing data volumes are preserved; no destructive migration is required.

### Updating an existing installation
- Back up `.env`, PostgreSQL and uploads first.
- Replace application files while preserving `.env` and Docker volumes.
- Run `docker compose up -d --build`, then verify `/health`.
- Do not run the fresh installer against an existing production volume.

---

# Previous release documentation

## Updating an existing v1.05.x deployment

This release does not require a database migration. To update an existing installation, **do not run `install.sh`** and do not remove Docker volumes.

1. Back up the existing `.env`, PostgreSQL database, and uploads volume.
2. Extract this bundle to a temporary directory.
3. Copy the new application files over the existing application directory, preserving the existing `.env` and Docker volumes.
4. From the existing application directory, run:

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:3000/health
```

Keep the existing `ENCRYPTION_KEY`, `SESSION_SECRET`, database credentials, Zitadel settings and public URL unchanged. Do not use a fresh-install package to overwrite an existing `.env` or initialize a new database over production data.

## Fresh installation

This package is the complete application deployment bundle. It initializes a new PostgreSQL database from `db/init.sql` when the PostgreSQL data volume is first created.

**This package is intended for a new, empty deployment.** Do not point it at an existing production database or reuse an existing production Docker volume. The installer does not erase Docker volumes.

### Requirements

- Ubuntu Server or another Docker-compatible Linux host
- Docker Engine and Docker Compose plugin
- Public HTTPS URL and reverse proxy / Cloudflare Tunnel
- Zitadel OIDC application

### Install

```bash
unzip mesina-unified-support-v1.06.0-fresh-install.zip
cd support-main
chmod +x install.sh start.sh
./install.sh
```

Edit `.env` and set:

- `APP_BASE_URL` to the public HTTPS URL
- `ZITADEL_ISSUER`
- `ZITADEL_CLIENT_ID`
- `ZITADEL_CLIENT_SECRET`
- `BOOTSTRAP_ADMIN_EMAIL` to the exact email claim for the first Super Admin

Then start the stack:

```bash
./start.sh
docker compose ps
curl -fsS http://127.0.0.1:3000/health
```

The application listens on host port `APP_PORT` (default `3000`). Configure the reverse proxy to forward HTTPS traffic to that port. Zitadel's redirect URI must be `https://YOUR-HOST/callback`.

### Database and secrets

- `db/init.sql` is the single database initialization script.
- PostgreSQL initializes it automatically only when its data directory is empty.
- Keep `.env` backed up securely. The `ENCRYPTION_KEY` is required to decrypt stored email, WhatsApp and Messenger credentials. Never rotate it without a planned re-encryption procedure.
- Back up the database and `/app/uploads` volume regularly.
- Never publish `.env`, access tokens, App Secrets or webhook verify tokens.

## WhatsApp Cloud API setup

1. In [Meta for Developers](https://developers.facebook.com/), create or select a Meta app and add the **WhatsApp** product.
2. Connect the correct WhatsApp Business Account and register the business phone number.
3. In WhatsApp API Setup, copy the **Phone Number ID** and **WhatsApp Business Account ID**.
4. In Meta Business Settings, create a System User and generate a long-lived access token with the required WhatsApp permissions, normally `whatsapp_business_messaging` and `whatsapp_business_management`.
5. In Admin Settings → WhatsApp Cloud API, enter the account name, Phone Number ID, Business Account ID, App ID, App Secret, access token and a strong verify token.
6. Copy the displayed webhook callback URL. In WhatsApp → Configuration in Meta for Developers, set that callback URL and the exact verify token entered in the Admin Portal.
7. Subscribe the webhook to the `messages` field.
8. Send a test message to the connected business number and confirm that it appears in the Unified Inbox.

Use HTTPS. The Meta app, business and phone number must satisfy Meta's current verification, review and production requirements. Keep all credentials private.

## Facebook Messenger setup

1. In [Meta for Developers](https://developers.facebook.com/), create or select a Business app.
2. Add the **Messenger** product and select the Facebook Page that will receive customer messages.
3. Generate a Page Access Token for that Page. Grant the permissions required by Meta for Page messaging and webhook subscription (commonly `pages_messaging`, `pages_manage_metadata`, and applicable Page read permissions).
4. Copy the Facebook Page ID, Meta App ID and App Secret. Create a strong webhook verify token.
5. In Admin Settings → Facebook Messenger, enter the account name, Page ID, App ID, App Secret, Page Access Token, verify token and Graph API version (defaults to the current Meta Graph API v27.0). Save the Page.
6. Copy the webhook callback URL displayed in the Admin Portal.
7. In Messenger → Settings → Webhooks in Meta for Developers, enter the callback URL and the exact verify token. Subscribe to the `messages` webhook field and subscribe the app to the Page.
8. Send a test message to the Page from a Facebook account that is not the Page itself. Confirm that the inbound message appears in the Unified Inbox, then test a reply.

Messenger uses a Page-scoped user ID (PSID) to associate messages with contacts. Outbound replies are subject to Meta's messaging policies and customer-care window. App Review, business verification and Live mode may be required before production messaging. Review the current Meta requirements before launch.

## Included capabilities

- Zitadel-authenticated support portal
- Unified Inbox for Email, WhatsApp, Facebook Messenger and Website Live Chat
- Agent, team, role and permission management
- Email inbox configuration and routing
- WhatsApp Cloud API inbound webhooks and outbound text replies
- Facebook Messenger Page webhook integration and outbound text replies
- Website Live Chat widget
- Branding and icon settings
- Agent activity and audit history
- SQL database export and restore

## Operational notes

- Configure Meta callback URLs only after the public HTTPS endpoint is reachable.
- Meta webhook signatures are validated using the configured App Secret.
- WhatsApp and Messenger credentials are encrypted at rest using `ENCRYPTION_KEY`.
- Test media, interactive messages, templates, attachments, delivery receipts and edge cases separately before production rollout. The current Messenger reply interface sends text replies; unsupported inbound payloads are represented by a message placeholder.
- Follow Meta's current platform policies and documentation; permission names and review requirements can change.


## Version 1.04.2 — Visitor tracking and real-time inbox
- Captures a live-chat visitor's public IPv4 address; private/local addresses are not stored.
- Displays the visitor IPv4 in the live-chat conversation header.
- Includes visitor IP, all channels, conversation details and message history in the conversation CSV export.
- Database SQL export includes the visitor IP field and real-time PostgreSQL notification trigger.
- PostgreSQL notifications and authenticated Server-Sent Events refresh all agents' Unified Inbox and open threads as messages arrive across email, WhatsApp, Facebook Messenger and live chat.
- Email IMAP synchronization checks every 15 seconds; messages are automatically ingested into the Unified Inbox without a manual page refresh.
- Super Admin can use Admin Settings → Export conversations (.csv) for a portable reference archive.


## v1.04.2 hotfix
- Starts one persistent PostgreSQL LISTEN connection during application startup rather than on every Docker health check.
- Keeps `/health` read-only so repeated checks do not consume database pool connections.
- Corrects public IPv4 validation for visitor tracking.


## v1.04.5 – Live Chat real-time and visitor IP fix

- Live Chat message inserts now publish PostgreSQL notifications; authenticated agent inboxes receive updates over Server-Sent Events without manual refresh.
- Corrected SSE framing and newline handling so browsers can parse events reliably.
- Visitor IPv4 is refreshed on each visitor message and displayed in the agent conversation header, including an explicit diagnostic state when no public IPv4 is available.
- IPv4 capture prefers Cloudflare's `CF-Connecting-IP`, then proxy IP headers, and stores only validated public IPv4 addresses.
- Existing PostgreSQL volumes are migrated at application startup; no database reset is required.

## v1.04.6 – Visitor IPv4 proxy-header selection fix

Visitor IPv4 detection now validates each available address source independently (Cloudflare `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, each `X-Forwarded-For` entry, Express `req.ip`, and the socket peer). A private address supplied by an intermediate proxy no longer masks a valid public IPv4 address in a later forwarded header. Non-public and documentation IPv4 ranges are rejected. IPv6-only visitors still correctly have no IPv4 address to record; in that case the deployment must retain the visitor's IPv6 separately if it needs a complete address record.

This change does not override the reverse proxy's responsibility to sanitize forwarded headers and restrict direct access to the application port. Cloudflare Tunnel / reverse-proxy configuration must forward the original client address.


## v1.04.7 – Claim enforcement and IP audit trail

- All outbound replies require an explicit claim by the responding user. A separate `claimed_by` / `claimed_at` marker is recorded; assignment alone does not count as a claim. The check is enforced in the reply INSERT at the database query boundary, not only in the browser.
- Agents must explicitly claim an inquiry before replying. If a manager assigns an inquiry to an agent, that agent must still click Claim. An inquiry claimed by another agent cannot be answered by the current user.
- The agent interface disables the reply composer until the current user owns the claim; internal notes remain available according to existing permissions. Reassignment clears the prior claim and requires the new assignee to claim it.
- Live Chat visitor profiles now retain public IPv4 and public IPv6 addresses when available and display both in the conversation header.
- Conversation claim, assignment, reply, internal note, and status actions write audit details including visitor IPv4/IPv6, agent source IP, public agent IP when available, user agent, action, and timestamp.
- Existing PostgreSQL volumes are upgraded through idempotent runtime ALTER TABLE migrations; no volume deletion or database reset is required.

## v1.04.8 incoming message notifications
- Agent inbox uses the existing PostgreSQL LISTEN/NOTIFY + SSE channel to announce inbound messages.
- Agents can toggle an in-app sound alert and desktop browser notifications from the header. Preferences are stored in that browser.
- Incoming messages show a clickable in-app banner with visitor, channel and message preview; clicking opens the conversation.
- Browser desktop notifications require HTTPS and explicit permission. Sound playback begins after an agent enables sound / interacts with the page, due to browser autoplay restrictions.
- Notification events are generated by the database message trigger and only inbound messages trigger an alert in the agent UI.

## Version 1.05.4 — High-contrast sidebar branding (hotfix)

- Fixed low-contrast Mesina Farms brand text in the dark sidebar; company name now displays in white.
- Improved subtitle contrast, inactive navigation labels, icons, active navigation and hover states.
- Improved collapse control and sidebar user text contrast.
- Preserved the existing sidebar layout, logo, branding settings and theme behavior.

## Version 1.05.4 — Deletion fixes and active team membership (hotfix)

- Fixed customer-directory contact removal: deleting a customer now safely detaches the profile from its conversations, preserving conversation and message history instead of failing on the database foreign key.
- Hardened connected email account removal: mailbox history remains available, account references are detached, ingestion receipts are cleared, and the deletion audit entry is committed atomically.
- Restricted the email-account Remove control to Admin and Super Admin accounts and added visible failure feedback.
- Removed inactive agents from team member selectors and team member lists/counts. Existing inactive memberships are excluded from the Teams screen.
- Updated the application, package, API and static asset versions to 1.05.4.

## Version 1.05.2 — Customizable sidebar icon library

- Replaced text-symbol navigation marks with crisp, scalable outline SVG icons.
- Added an icon library with 21 choices for each sidebar section.
- Added independent icon foreground and background color controls per section.
- Added live previews while editing sidebar icon selections and colors.
- Saved icon selections and colors in the existing UI preferences setting; no new database migration is required.

## Version 1.05.1 — Business-hours time validation fix

- Fixed business-hours validation so valid browser time values in `HH:MM` format are accepted.
- Kept the native time picker, which displays localized AM/PM time where supported; users do not need to enter 24-hour time manually.

## Version 1.05.0 — Notification preferences, canned responses and themes

- Notification sound and desktop alerts are enabled by default (browser permission is still required for desktop notifications).
- Agents can select Gentle, Chime, Urgent, Bell or Soft notification tones and enable a short repeating nag alert.
- Added shared canned response management with category, likely customer question, suggested reply and follow-up options. Responses can be inserted directly into the inbox composer.
- Added persistent light/dark theme selection with dark-mode surface, text, form and message contrast overrides.
- Fresh install schema includes the `canned_responses` table; server startup also creates it safely for existing databases.
