# Test fixture only: Rocky Linux 9 with systemd as PID 1, OpenSSH, cronie, sudo and a demo unit.
FROM rockylinux:9
RUN dnf -y install openssh-server cronie sudo procps-ng systemd && dnf clean all \
 && useradd -m serverpilot \
 && echo 'serverpilot:serverpilot-test-only-password' | chpasswd \
 && echo 'serverpilot ALL=(root) /usr/bin/systemctl' > /etc/sudoers.d/serverpilot && chmod 0440 /etc/sudoers.d/serverpilot \
 && echo 'UseDNS no' > /etc/ssh/sshd_config.d/10-test.conf \
 && printf '[Unit]\nDescription=ServerPilot test-only demo service\n[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/spdemo.service \
 && systemctl enable sshd crond spdemo \
 && systemctl mask systemd-logind.service getty.target console-getty.service
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
