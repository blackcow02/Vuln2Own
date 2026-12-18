# 0012. Light / dark / system themes

- Status: Done

## Acceptance criteria

- [x] CSS variables define dark (default) and light palettes, including badge and accent tokens; `prefers-color-scheme: light` applies light when the user chose System
- [x] `users.theme` column (migration 0008, default `dark`) and `core.User.Theme`
- [x] Settings → Appearance selector (Dark / Light / System) available to every role; `POST /settings/theme`
- [x] Layout renders `<html data-theme="light|dark">` for explicit choices and omits it for System; login page defaults to dark
- [x] Settings link shown to engineers too (Appearance and timezone; security-only sections remain hidden)
- [x] Tests for default theme, update, validation and migration count
