# 0009. Post-login setup wizard

- Status: Done
- ADRs: 0008, 0012

## Goal

After the first IT Security sign-in, verify the components Vuln2Own needs
(Fireworks key, scanners) and let the user install missing scanners or skip,
so a fresh local run is self-explanatory.

## Acceptance criteria

- [x] `Service.SetupStatus` reports model key set, dismissed, ready, scanner statuses, case and import counts
- [x] `Service.DismissSetup` persists `setup.dismissed` in `settings`
- [x] IT Security login redirects to `/setup` when not dismissed and not ready; otherwise `/`
- [x] `/setup` page shows: 1) Fireworks key status + env instructions, 2) scanner status with Install buttons (returning to `/setup`), Scout Settings link, 3) demo data counts + links
- [x] "Continue to Vuln2Own" posts `/setup/done`, sets dismissed, redirects `/`
- [x] Sidebar has a Setup link for IT Security
- [x] API: `GET /api/v1/setup`, `POST /api/v1/setup/dismiss`
- [x] Tests for web login/setup flow and app SetupStatus/DismissSetup; smoke-tested login redirect, page, dismiss, second login and API
- [x] README and design doc updated

## Notes

The model key is read from the environment only (ADR 0012), so the wizard shows
the export command instead of an in-app field.
