# 0025. Delete tracked container image (untrack and allow re-scan)

- Status: Done

## Acceptance criteria

- [x] Tracked images is display-only; images are added/removed through scan schedules — deleting the last schedule for an image untracks it
- [x] `Store.DeleteImage` removes the image, its reports (and report diffs), its container findings, container cases for that image, and schedules in one transaction; logs `image_deleted` activity
- [x] After the last schedule is deleted the image (and its reports/findings/cases) is removed and can be added/scanned again (allowlist re-checked); schedules may target already-tracked allowlisted images
- [x] Tests cover deletion of image/report/finding/case, schedule delete untracking, re-add allowed, and not-found on second delete
