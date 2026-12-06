# Web Monitor — security model

## Read-only by design

The module never performs: firewall changes, IP blocking, service restarts, configuration writes, log deletion, permission changes, package installation, cron changes or database writes. Alerts and diagnosis only inform. There is no "remediate" action anywhere in the module.

## Remote commands

* Every remote command is a **fixed template** in `discover.rs`, `tail.rs` or `health.rs`. Interpolated values are restricted and quoted:
  * paths: absolute, `[A-Za-z0-9/._-+@:~,]` only, no `..` segments (`valid_remote_path`), then POSIX single-quoted (`sh_quote`, which also rejects NUL/CR/LF);
  * inode numbers: digits only; byte offsets/limits: integers;
  * service names: `admin::valid_service_name`; probe host/path: restricted character sets; status URL: loopback only;
  * Include globs during fallback discovery: `[A-Za-z0-9/._-*?[]]` only.
* Nothing from log content is ever used to build a command. Log lines are only parsed as data.
* Discovery uses read-only commands (`cat`, `head`, `stat`, `ls`, `find -inum`, `httpd -v/-V/-M/-S/-t -D DUMP_INCLUDES`, `nginx -v/-T`, `systemctl is-active`, `date`, `id`). `httpd -t` only parses the configuration; it does not start, stop or reload anything.
* Health commands: `systemctl is-active` / `service status`, `ps -C`, `cat /proc/...`, `curl` GET to loopback.

## Privileges

Commands run as the SSH user. Sudo is used only when the user explicitly enables it for discovery or for a monitor; then commands are wrapped as `sudo -n -- sh -c '<template>'` (fails fast without a NOPASSWD rule) or, if the user also allowed it, `sudo -S` with the stored sudo/SSH password read from Windows Credential Manager inside the backend. Passwords never reach the renderer or disk. There is no silent escalation.

## Credentials and storage

* No secrets are stored in `webmon.json` or history; SSH host-key validation is unchanged (monitors reuse already verified sessions).
* History contains aggregated, redacted data only: per-minute counts, top-200 client IPs and URLs per minute, health samples, events, alerts. Raw log lines are never persisted. The in-memory record ring (for investigation) is discarded when monitoring stops.
* IP addresses are personal data in many jurisdictions: retention is configurable (1/7/30/custom days + quota) and per-monitor history can be deleted with the configuration.

## Redaction

* Query strings: values of sensitive parameters (`password`, `pass`, `pwd`, `token`, `*_token`, `auth`, `authorization`, `key`, `apikey`, `api_key`, `secret`, `client_secret`, `session`, `sessionid`, `sid`, `phpsessid`, `jsessionid`, `signature`, `code`, and any name containing `token`/`passw`/`secret`) become `[redacted]`; long values become `[long]`.
* Paths: opaque high-entropy segments (≥24 chars with letters and digits) become `:token`; paths are clipped to 512 characters, User-Agents to 256.
* `Cookie`, `Authorization` and `Proxy-Authorization` header fields in a format are consumed and dropped.
* Error-log messages pass through the existing secret redactor (password/token assignments, private-key blocks) and are clipped.
* Exports (CSV/PDF) contain the same redacted data, carry a UTC generation timestamp and state whether data is sampled (record ring) or aggregated.

## CSV safety

All CSV cells go through `export::csv_cell`: cells starting with `= + - @ TAB CR` are prefixed with `'`; quotes, commas and newlines are RFC 4180-quoted.

## Network exposure

* mod_status is requested only on the server's loopback through SSH; ServerPilot never opens or exposes the endpoint.
* The optional external probe is a single GET from this PC to a URL the user typed.
* No log content is sent to AI providers by this module.

## Production safety during testing

All Phase 4 tests use synthetic logs: unit tests, a local POSIX shell, and the loopback dev SSH server in exec mode (`DEVSSHD_EXEC_BASH`) with an isolated data directory. No production server was contacted.
