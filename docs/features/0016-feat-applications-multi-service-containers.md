# 0016. Applications list and containers used by multiple applications

- Status: Done
- ADR: [0020](../adr/0020-adr-applications-and-multi-service-containers.md)

## Acceptance criteria

- [x] `evidence.World.Applications()` derives applications (name, teams, servers, images) from CMDB, deploys and image labels; `core.Service.ListApplications` exposes them
- [x] Migration 0013 adds `images.services_json`; `core.Image.Services` and `store.UpdateImageServices` persist multiple applications per image (legacy `service` kept as joined text)
- [x] `core.Service.UpdateImageServices` persists applications (inventory list or custom typed names) and updates world labels; image teams are the union of its applications' teams
- [x] Inventory images inherit applications automatically from deploy data until explicitly edited
- [x] Container detail lists applications and edits them with checkboxes; container list shows applications; server edit offers the applications list (datalist)
- [x] Tests for applications derivation, multi-service persistence, team union, world label update and validation
