#!/bin/sh
/usr/sbin/crond
exec /usr/sbin/sshd -D -e
