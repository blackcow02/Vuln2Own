#!/usr/bin/env bash
# Download the bundled CISA KEV and EPSS feeds into data/feeds/.
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p data/feeds

curl -fsSL -o data/feeds/kev.json \
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
curl -fsSL -o data/feeds/epss.csv.gz \
  "https://epss.cyentia.com/epss_scores-current.csv.gz"

ls -lh data/feeds/kev.json data/feeds/epss.csv.gz
