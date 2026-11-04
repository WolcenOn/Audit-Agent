# Authentication & Attack Detection (v1.7)

Audit Agent v1.7 adds lightweight SSH authentication telemetry without storing raw logs. On each scheduled scan the agent reads only new OpenSSH journal entries since its persisted cursor, converts relevant entries to structured events, and discards the raw journal text.

## Events

- `SSH_LOGIN_FAILED` — failed SSH authentication attempt. Severity WARNING.
- `SSH_LOGIN_SUCCESS` — successful non-root SSH authentication. Severity INFO.
- `SSH_ROOT_LOGIN` — successful SSH authentication as root. Severity HIGH.
- `SSH_LOGIN_NEW_SOURCE` — first successful SSH login observed from a source IP. Severity WARNING.
- `SSH_BRUTE_FORCE_SUSPECTED` — at least 5 failed SSH authentications from the same source IP within 2 minutes. Severity HIGH.

The brute-force threshold is intentionally deterministic in this release. It is not an ML/anomaly score.

## Data handling

The agent does not ship `journald` or `auth.log` contents. Events contain only the timestamp and security-relevant structured fields such as source IP, target user, authentication method and aggregate attempt count.

The scanner service continues to run as the unprivileged `audit-agent` user. The installer adds that user to `systemd-journal` when the group exists, granting read-only journal access.

## Dashboard

The Hub v1.7 dashboard adds a 24-hour Authentication & Attack Signals section for failed logins, successful logins, root logins, new source IPs and brute-force alerts. HIGH signals also feed the existing risk score and Attention Required panel.

## DDoS and port scans

v1.7 does **not** label network spikes as DDoS or port scans yet. Reliable detection requires additional connection-rate/network telemetry. Future work will add summarized local signals such as connection-rate spikes, SYN anomalies and scan-like fan-out, while avoiding packet/log collection by default.


### Password authentication disabled

When OpenSSH has `PasswordAuthentication=no`, rejected unknown users may be logged as `Invalid user ... from ...` rather than `Failed password`. v1.7.3 treats those pre-auth rejections as `SSH_LOGIN_FAILED` and deduplicates messages from the same sshd child process.
