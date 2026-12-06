# Test fixture only: CentOS 7.9 (EOL) legacy target with OpenSSH 7.4, cronie, SysV `service`/chkconfig
# and sudo. Never use these credentials or this image outside local integration tests.
FROM centos:7
RUN sed -i -e 's/^mirrorlist/#mirrorlist/' -e 's|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo \
 && yum -y install openssh-server cronie initscripts chkconfig sudo procps-ng which \
 && yum clean all && rm -rf /var/cache/yum
# serverpilot: sudo with password for service/chkconfig/crontab
# spnopass:    NOPASSWD sudo for crontab only
# spnosudo:    no sudo rights at all
RUN useradd -m serverpilot \
 && echo 'serverpilot:serverpilot-test-only-password' | chpasswd \
 && echo 'serverpilot ALL=(root) /sbin/service, /usr/sbin/service, /sbin/chkconfig, /usr/bin/crontab' > /etc/sudoers.d/serverpilot \
 && chmod 0440 /etc/sudoers.d/serverpilot \
 && useradd -m spnopass && echo 'spnopass:serverpilot-test-only-password' | chpasswd \
 && echo 'spnopass ALL=(root) NOPASSWD: /usr/bin/crontab' > /etc/sudoers.d/spnopass && chmod 0440 /etc/sudoers.d/spnopass \
 && useradd -m spnosudo && echo 'spnosudo:serverpilot-test-only-password' | chpasswd \
 && sed -i 's/^Defaults *requiretty/#&/' /etc/sudoers \
 && sed -i '/pam_systemd/d' /etc/pam.d/system-auth /etc/pam.d/password-auth \
 && echo 'UseDNS no' >> /etc/ssh/sshd_config \
 && ssh-keygen -A \
 && mkdir -p /var/log/spdemo && echo 'legacy fixture log line' > /var/log/spdemo/app.log && chmod 644 /var/log/spdemo/app.log
COPY spdemo.init /etc/init.d/spdemo
COPY seed-root-crontab.sh /tmp/seed-root-crontab.sh
COPY cron.d/ /etc/cron.d/
RUN sh /tmp/seed-root-crontab.sh && rm /tmp/seed-root-crontab.sh && chmod 644 /etc/cron.d/sp-fixture && chmod 600 /etc/cron.d/sp-private
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /etc/init.d/spdemo /entrypoint.sh && chkconfig --add spdemo
EXPOSE 22
CMD ["/entrypoint.sh"]
