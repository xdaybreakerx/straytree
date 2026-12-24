# Security and privacy

Report suspected security issues in GitHub issues. Include the platform, the Git version, the Straytree version (`generator.version` in `--json` output) and a minimal reproduction using a disposable repository. Anyone who can see the repository can read an issue, so leave out credentials, identity keys, real scans and private repository contents.

Straytree inspects local Git data. Use trusted scan roots. Registered worktrees can point outside those roots. A report describes the evidence available at scan time and cannot establish that work is backed up or disposable.

Use `--redact` before sharing and review the result. Process names, PIDs, ports, timestamps and counts can still be identifying. Keep identity keys private and separate from reports. Reusing a key makes observations linkable across scans.
