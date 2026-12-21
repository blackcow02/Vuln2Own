# 0025. Delete tracked container image (untrack and allow re-scan)

- Status: Done

## Acceptance criteria

- [x] Tracked images table on Scans & reports has a Delete button (IT Security, CSRF, confirm dialog) → `POST /scans/images/delete`
- [x] `Store.DeleteImage` removes the image, its reports (and report diffs), its container findings, container cases for that image, and schedules in one transaction; logs `image_deleted` activity
- [x] After delete the image is no longer tracked and can be scanned/added again (single-scan rule and allowlist re-checked)
- [x] Test covers deletion of image/report/finding/case, re-add allowed, and not-found on second delete
