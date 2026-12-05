# Security

Use only databases you own or are authorized to export. The application opens the encrypted source read-only, processes it locally, and refuses to overwrite existing outputs. The output is plaintext, even in ZIP form. Save to a private, non-synced location. Keep the original encrypted database. Delete plaintext exports after migration; deletion does not guarantee erasure from SSDs or backups. Never open exported CSVs in spreadsheet software because data can be interpreted as formulas.

No intentional telemetry or network access. Credentials are not passed as command-line arguments, logged or written to temporary files. The UI clears the password after attempts. This does not guarantee complete memory zeroization or protection against other software on the same computer. Only open trusted KDBX files; hostile inputs may exhaust memory or processing resources. The project is not independently audited. DMGs are ad-hoc signed, not Apple-notarized.

Report potential vulnerabilities privately using GitHub Security → Report a vulnerability if enabled. Do not attach real secrets or databases to public issues. Use synthetic reproductions.
