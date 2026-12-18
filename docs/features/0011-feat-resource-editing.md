# 0011. Edit resources (servers and container images)

- Status: Done
- ADRs: 0007, 0012

## Acceptance criteria

- [x] `hosts` table (migration 0007) seeded from the synthetic world on first run; stored edits reload into the evidence world at startup
- [x] IT Security edit form on `/resources/server/{hostname}`: IP, team, service, environment, CMDB owner name/email; owner email must exist in the directory
- [x] IT Security edit form on `/resources/container/{ref}`: owning service
- [x] Edits persist in SQLite, update the in-memory evidence world (mutex-protected), and show a saved/error message
- [x] Tests for host edit persistence/evidence refresh, directory validation, world reload, and image service edit

## Multi-team and comments

- Resources can be associated with multiple teams (`hosts.teams_json`); IT Security edits the team list, other associated teams edit the remaining fields and add notes.
- Comments/notes can be added on cases (drawer) and resources (detail pages), stored in the `comments` table.

## Notes

Container images exist in the `images` table once scanned/uploaded; host records
are seeded from `data/synthetic/cmdb.csv` and then owned by the database.
