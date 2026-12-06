# Controlled SSH/SFTP fixture

Run `docker compose -f tests/ssh-fixture/compose.yaml up -d`. It exposes OpenSSH only on `127.0.0.1:22222`; credentials are deliberately test-only (`serverpilot` / `serverpilot-test-only-password`). The `state/` volume retains server host keys over normal restarts. `data/` is the fixture's only mounted test directory.

To test a deliberate host-key change, stop the fixture, delete only `tests/ssh-fixture/state/ssh_host_*`, then start it again. This is a test fixture only: never copy its credentials, keys, or compose design to production.
