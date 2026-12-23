#!/bin/zsh
# One pass over the LANL auth archive (docs/evaluation/public-lanl/README.md): gzip's CRC check
# (a nonzero pipeline status means a corrupt archive), counts, time range and order, an hourly
# record index, and every line at a red-team time (for label qualification).
# Usage: scripts/lanl_profile_auth.sh RAW_DIR OUT_DIR   (OUT_DIR outside the repository)
set -o pipefail
RAW=$1 OUT=$2
mkdir -p $OUT
gzcat $RAW/redteam.txt.gz > $OUT/redteam.txt
start=$(date +%s)
gzip -dc $RAW/auth.txt.gz | LC_ALL=C awk -v RTOUT=$OUT/auth-at-redteam-times.txt \
  -v HOUROUT=$OUT/auth-hours.txt -f ${0:A:h}/lanl_profile_auth.awk $OUT/redteam.txt - \
  > $OUT/auth-profile.txt
echo "pipeline_status $?" >> $OUT/auth-profile.txt
echo "elapsed_seconds $(( $(date +%s) - start ))" >> $OUT/auth-profile.txt
