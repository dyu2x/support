# Mesina Farms Unified Support — Changelog

All notable changes are documented here in reverse chronological order. Dates use YYYY-MM-DD. Patch-level fixes and hotfixes remain recorded under the exact version in which they shipped.

## [1.06.0] — 2026-12-19

### Added
- Conversation priorities: Low, Normal, High and Urgent.
- Personal saved inbox views with per-user persistent filter settings.
- Bulk conversation actions for priority, status, assign-to-self and unassign.
- Live conversation viewing awareness with expiring agent-presence records.
- In-app About page with current version and release history.

### Changed
- Inbox conversation cards display priority.
- Conversation thread provides a priority selector.
- Version is exposed in the header, `/api/version`, `/health`, package metadata and server startup log.

### Database
- Added `saved_inbox_views`, created both by fresh-install SQL and idempotent runtime schema setup.
- Existing conversations, messages, credentials, users, integrations and uploads are preserved.

## [1.05.4] — 2026-12-18

### Fixed — hotfixes
- Customer deletion detaches the customer profile from conversations while preserving conversation and message history.
- Email account removal safely detaches mailbox history, clears ingestion receipts and records the deletion atomically.
- Inactive agents are excluded from team member selectors, lists and counts.
- Dark sidebar branding, navigation labels, icons, active states and hover states receive contrast fixes.

### Changed
- Email account removal is restricted to Admin and Super Admin.

## [1.05.2] — 2026-12-18

### Added
- Customizable sidebar icon library with 21 outline icon choices.
- Independent icon foreground and background colors per sidebar section.

## [1.05.1] — 2026-12-18

### Fixed
- Business-hours validation accepts valid browser `HH:MM` time values.

## [1.05.0] — 2026-12-18

### Added
- Notification sound and desktop alert preferences, selectable tones and repeating alerts.
- Shared canned responses with categories, suggested customer questions and follow-up options.
- Persistent light/dark theme selection.

---

Historical scope note: this initial changelog is reconstructed only from the release notes included in the supplied v1.05.4 source archive. Undocumented earlier hotfixes are intentionally not fabricated. Add each future patch or hotfix here in the same release that ships it, and mirror user-facing summaries in the in-app About page.
