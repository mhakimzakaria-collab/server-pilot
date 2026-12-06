#!/usr/bin/with-contenv bash
# Test fixture only: allow local (direct-tcpip) forwarding to the fixture MariaDB so the
# database tunnel can be integration-tested. Remote/gateway forwarding stays disabled.
CFG=/config/sshd/sshd_config
if [ -f "$CFG" ]; then
  sed -i -E 's/^#?AllowTcpForwarding.*/AllowTcpForwarding local/' "$CFG"
  grep -q '^PermitOpen' "$CFG" || echo 'PermitOpen mariadb:3306' >> "$CFG"
fi
