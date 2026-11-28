# hosts-file-audit

Read-only syntax checker for hosts-file IP-to-hostname mappings. It validates IPv4/IPv6 literals, hostname labels, required aliases, and duplicate hostnames. It never performs DNS lookups or edits the source file.

## Requirements

Python 3.11 or newer. Standard library only.

## Usage

```powershell
python hosts_audit.py C:\Windows\System32\drivers\etc\hosts
python hosts_audit.py .\hosts.sample --json
```

Lines beginning with `#` and trailing inline comments are ignored. Exit codes: 0 valid, 1 findings, 2 unreadable file.

## Tests

```powershell
python -m unittest -v
```

## License

MIT. See [LICENSE](LICENSE).
