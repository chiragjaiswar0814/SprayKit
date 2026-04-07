# SprayKit

SprayKit is a defensive **SSH exposure & hardening auditor**.

It connects to an SSH service **without attempting passwords**, then reports what it can learn from the handshake:

- SSH banner (often includes OpenSSH version)
- Server host key type/size and SHA-256 fingerprint
- Advertised crypto algorithms (KEX, ciphers, MACs, compression)
- Enabled authentication methods (via non-credentialed `none` auth probe)

This is useful for:

- Finding servers that still allow password auth / keyboard-interactive
- Spotting weak legacy crypto still advertised
- Inventorying SSH posture across subnets

## Why this exists

A lot of SSH compromise starts with:

- Password authentication left enabled on internet- or corp-exposed hosts
- Weak/legacy crypto kept around “for compatibility”
- Uncontrolled drift in `sshd_config` across fleets

SprayKit gives you a fast way to **audit** and prioritize hardening.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Single host:

```bash
python3 spraykit.py -t 192.168.1.10
```

Multiple targets (repeatable `-t`, comma-separated, or CIDR):

```bash
python3 spraykit.py -t 192.168.1.10,192.168.1.11 -t 10.0.0.0/24
```

Targets from file:

```bash
python3 spraykit.py -T targets.txt
```

Tune concurrency/timeout and export JSON:

```bash
python3 spraykit.py -t 10.0.0.0/24 -c 128 --timeout 4 --json report.json
```

Optional policy check: warn if banner suggests OpenSSH older than your baseline:

```bash
python3 spraykit.py -t 10.0.0.0/24 --min-openssh 8.0
```

## Output

- **OK**: handshake worked, no obvious red flags from advertised posture
- **WARN**: password/keyboard-interactive enabled or weak algorithms present
- **CRITICAL**: extremely unsafe findings (e.g. `none` auth appears allowed)
- **DOWN**: no SSH reachable / refused / timed out

## Hardening recommendations (quick)

- Disable password auth where possible:
  - `PasswordAuthentication no`
  - Prefer keys + MFA / PAM where appropriate
- Consider disabling keyboard-interactive unless you explicitly require it.
- Remove weak algorithms and legacy host keys.
- Restrict exposure:
  - Limit SSH to management networks / VPN
  - Add rate limiting / fail2ban

## Notes

- This tool intentionally does **not** attempt credential guessing.
- Some servers may not reveal full details depending on configuration and SSH implementation.
