# Login Attempt Control System

A brute-force and credential-stuffing defense for authentication endpoints. It tracks failed logins, applies progressive delays, locks accounts for 15 minutes after 5 consecutive failures, throttles abusive IP addresses, and writes every security-relevant event to a JSON audit log.

Pure Python 3 standard library. No dependencies.

---

## Table of contents

- [Features](#features)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Audit log format](#audit-log-format)
- [Test results](#test-results)
- [Security design decisions](#security-design-decisions)
- [Threat model and limitations](#threat-model-and-limitations)
- [Standards mapping](#standards-mapping)
- [Project structure](#project-structure)
- [Future work](#future-work)

---

## Features

| Control | Behavior |
|---|---|
| Failed-login counter | Consecutive failures tracked per username in SQLite; reset on successful login |
| Progressive delay | After failure *n*, the next attempt is refused for `1s * 2^(n-1)` (1s, 2s, 4s, 8s) |
| Account lockout | 5 consecutive failures triggers a 15-minute lockout |
| IP throttling | 20 failures from one IP within 15 minutes triggers a 15-minute IP block |
| Audit logging | JSON-lines log of failures, lockouts, blocked attempts, expiries and successes |
| Anti-enumeration | Unknown usernames are tracked and answered exactly like real ones |

## How it works

Each login request passes through these checks in order:

```
login(username, password, ip)
  |
  1. IP blocked?                 -> IP_BLOCKED  (log IP_BLOCKED_ATTEMPT)
  2. Account locked?             -> LOCKED      (log LOCKED_ATTEMPT_BLOCKED)
  3. Lockout just expired?       -> reset counters (log LOCKOUT_EXPIRED)
  4. Inside progressive delay?   -> DELAYED     (log RATE_LIMITED)
  5. Verify password (constant-time, dummy hash for unknown users)
       |-- correct -> reset counters, SUCCESS   (log LOGIN_SUCCESS)
       '-- wrong   -> failures += 1
              |-- failures >= 5 -> lock 15 min  (log ACCOUNT_LOCKED, CRITICAL)
              '-- otherwise     -> set next delay (log LOGIN_FAILED)
           also: record IP failure; if IP over threshold -> block IP (log IP_BLOCKED)
```

Rejections at steps 1 to 4 happen before the password is checked, so an attacker learns nothing about whether a guess was correct while throttled or locked.




Integrating with a web framework: call `guard.login()` inside your login route, and pass the real client IP from a trusted source (see [limitations](#threat-model-and-limitations)).

## Configuration

```python
from login_guard import Config, LoginGuard

cfg = Config(
    max_failures=5,            # consecutive failures before lockout
    lockout_seconds=900,       # 15 minutes
    base_delay=1.0,            # progressive delay base (seconds)
    ip_max_failures=20,        # failures per IP per window before an IP block
    ip_window_seconds=900,
    ip_block_seconds=900,
)
guard = LoginGuard(config=cfg)
```

The clock is injectable (`LoginGuard(clock=...)`), which is how the tests simulate 24 hours of attack in seconds.

## Audit log format

One JSON object per line, suitable for ingestion by a SIEM (Splunk, ELK, Sentinel).

```json
{"ts": "2023-11-14T22:13:35.040000+00:00", "level": "CRITICAL", "event": "ACCOUNT_LOCKED", "username": "alice", "ip": "203.0.113.50", "consecutive_failures": 5, "lockout_seconds": 900}
```

| Event | Level | Meaning |
|---|---|---|
| `LOGIN_FAILED` | WARNING | Wrong credentials; includes failure count and next delay |
| `RATE_LIMITED` | INFO | Attempt rejected by progressive delay |
| `ACCOUNT_LOCKED` | CRITICAL | 5th consecutive failure; account locked |
| `LOCKED_ATTEMPT_BLOCKED` | WARNING | Attempt made while account was locked |
| `LOCKOUT_EXPIRED` | INFO | Lockout period served; counters reset |
| `IP_BLOCKED` | CRITICAL | IP exceeded the failure threshold |
| `IP_BLOCKED_ATTEMPT` | WARNING | Attempt from an already-blocked IP |
| `LOGIN_SUCCESS` | INFO | Successful authentication |

A complete sample is in `audit_log_sample.jsonl`.

## Test results

13 tests, all passing (`test_logs.txt`).

| Test | What it proves |
|---|---|
| `test_progressive_delay_doubles` | Delays are 1s, 2s, 4s, 8s |
| `test_immediate_retry_is_rate_limited` | Even the correct password is refused during a delay |
| `test_lockout_after_5_consecutive_failures` | Lockout triggers on exactly the 5th failure |
| `test_correct_password_rejected_while_locked` | Locked accounts reject valid credentials |
| `test_lockout_expires_after_15_minutes` | Still locked at 14 minutes, unlocked after 15 |
| `test_success_resets_failure_counter` | Counter resets after a successful login |
| `test_unknown_user_behaves_identically` | No username enumeration |
| `test_ip_blocked_when_spraying_many_accounts` | Credential stuffing is caught; other IPs are unaffected |
| `test_audit_log_records_lockout` | Lockout events appear in the audit log with the right fields |
| `test_naive_attacker_hammering_without_pause` | 1,000 back-to-back guesses: only 1 reaches the password check |
| `test_patient_attacker_respecting_delays_for_24h` | 380 guesses in 24 simulated hours (vs. 86,400+ unprotected); password never cracked; 95 lockouts logged |
| `test_lockout_with_real_time` | Works with the real system clock, not just the fake one |

## Security design decisions

- **Generic error messages.** The user never learns whether a username exists.
- **Unknown usernames are tracked and locked too.** A nonexistent account locks out like a real one, so lockout behavior cannot be used to discover valid accounts.
- **Timing equalization.** A dummy scrypt hash is computed for unknown users so response time does not reveal account existence.
- **Password storage.** scrypt (n=2^14, r=8, p=1) with a random 16-byte salt per user; comparison via `hmac.compare_digest`.
- **Rejection before verification.** Locked and delayed requests never reach the password check, which gives an attacker no oracle.
- **Concurrency safety.** A mutex serialises state changes, so parallel requests cannot race past the counter.
- **Two independent dimensions.** Per-username limits stop focused guessing; per-IP limits stop one source spraying many accounts.

## Threat model and limitations

This is an educational implementation. Known gaps and how they would be addressed in production:

| Limitation | Mitigation |
|---|---|
| **Lockout abuse (DoS):** an attacker can deliberately lock a victim out | Trusted-device or known-IP exemptions, CAPTCHA or MFA step-up instead of a hard lock, alerting on repeated lockouts |
| **Slow guessing:** about 380 guesses per day per account still threatens very weak passwords | Escalating lockouts (15 min, 1 h, 24 h), breached-password checks, password-strength policy, MFA |
| **Distributed attacks:** botnets using many IPs against one account are limited only by the per-account lockout | Global anomaly detection, device fingerprinting, risk-based authentication |
| **IP source trust:** behind a proxy, `X-Forwarded-For` is spoofable | Take the IP from a trusted proxy hop only |
| **Single-node storage:** SQLite and an in-process lock do not span multiple servers | Move counters to Redis with atomic operations (`INCR`, `EXPIRE`) or a shared database with row locks |
| **State growth:** every unknown username creates a tracking row | Periodic purge of stale, zero-failure rows |
| **Shared NAT:** many legitimate users behind one IP could trip the IP threshold | Tune thresholds; combine IP with other signals |

## Standards mapping

- **OWASP** Authentication Cheat Sheet: account lockout, generic error messages, and protection against enumeration
- **NIST SP 800-63B**: rate limiting of failed authentication attempts; verifier throttling
- **MITRE ATT&CK**: T1110 Brute Force (including .001 Password Guessing, .003 Password Spraying, .004 Credential Stuffing)
- **CWE-307**: Improper Restriction of Excessive Authentication Attempts

## Project structure

```
login_guard.py        Core module: LoginGuard, Config, Status, AuthResult
test_login_guard.py   Unit tests and simulated brute-force attacks
demo_bruteforce.py    Narrated demo that generates the sample audit log
test_logs.txt         Captured output of the test suite
demo_output.txt       Captured output of the demo
audit_log_sample.jsonl  Sample administrative audit log
README.md             This file
```

## Future work

- Escalating lockout durations for repeat offenders
- Redis backend for multi-server deployments
- Breached-password screening (e.g., k-anonymity lookups)
- TOTP/MFA step-up when risk is detected
- Alert webhooks on `ACCOUNT_LOCKED` and `IP_BLOCKED`
- Admin CLI to view and manually unlock accounts
