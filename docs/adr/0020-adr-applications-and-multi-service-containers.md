# 0020. Applications inventory and multi-service container images

- Status: Accepted
- Date: 2026-12-19

## Context

A container image is rarely used by a single service: `python:3.9-slim` runs
`data-etl` and `data-warehouse`, `alpine:3.9` runs `ci-runners` and
`fin-batch`, and applications are tied to the servers they run on. The
resource editor previously stored one free-text "owning service" per image.

## Decision

- Derive an **applications** list from the deploy inventory (`evidence.World`:
  CMDB `service`, `deploys.csv` service→host/image, image labels). Each
  application carries its teams, servers and container images; exposed via
  `core.Service.ListApplications`.
- Store an image's applications as a list (`images.services_json`, migration
  0013; `core.Image.Services`), keeping the legacy `service` column as the
  joined display string. `core.Service.UpdateImageServices` persists the list
  and updates the in-memory world labels (`SetImageServices`). Applications
  come from the inventory checkboxes **or** can be typed in
  (`new_applications`, comma-separated) so containers can be assigned
  applications that are not in the deploy inventory yet; custom ones show as
  checked "(custom)" entries.
- Tracked images that are in the deploy inventory **inherit their
  applications automatically** from `deploys.csv` / image labels when no
  explicit list has been saved; IT Security can override with the checkboxes
  (which persists `services_json`).
- Container detail (Resources) replaces the single "Owning service" text box
  with checkboxes of applications (showing each application's teams/servers);
  an image's teams are the union of its applications' teams. The container
  list shows the applications joined.
- Server detail keeps a single application/service (a server may be tied to
  one application) with a datalist of known applications.
- Ownership (internal/external, ADR 0019) is independent of applications.

## Consequences

- One image can route evidence to several teams; the tag cloud and cases are
  unchanged.
- Applications come from the synthetic world; editing the world CSVs is the
  way to add a new application for now.
