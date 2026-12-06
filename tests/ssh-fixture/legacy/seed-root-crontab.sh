#!/bin/sh
# Test fixture only: builds a large root crontab (1,100+ lines) resembling a long-lived production server:
# header comments, environment variables, blank lines, disabled entries and many jobs.
set -e
f=/tmp/root.crontab
{
  echo "# Root crontab for fixture host - managed by hand for years"
  echo "MAILTO=\"\""
  echo "SHELL=/bin/bash"
  echo "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin"
  echo ""
  i=1
  while [ $i -le 1100 ]; do
    if [ $((i % 50)) -eq 0 ]; then echo ""; echo "# ---- block $((i / 50)) ----"; fi
    m=$((i % 60)); h=$((i % 24))
    if [ $((i % 97)) -eq 0 ]; then
      echo "#$m $h * * * /opt/legacy/job-$i.sh   # disabled by ops"
    else
      echo "$m $h * * * /opt/app/bin/task-$i.sh >/dev/null 2>&1"
    fi
    i=$((i + 1))
  done
  echo "@reboot /opt/app/bin/on-boot.sh"
} > "$f"
crontab -u root "$f"
rm -f "$f"
