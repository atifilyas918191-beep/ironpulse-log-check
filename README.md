# IronPulse Fitness – Auth Log Brute-Force Checker

**Task 2 of the IronPulse security review.** IronPulse's team suspects someone is
guessing member passwords. This repo contains a script that generates a **fake**
auth log (normal logins plus one brute-force attack) and a checker that reads the
log and prints every suspicious line **with a reason**.

> All data is made up. Usernames are invented and IPs come from the
> documentation-only ranges `198.51.100.x` and `203.0.113.x`. No real IronPulse
> system or member data was used.

## Files

| File | Purpose |
|---|---|
| `generate_log.py` | Creates the sample log (normal traffic + one attack) |
| `check_log.py` | Reads a log and flags suspicious lines with reasons |
| `sample_auth.log` | Generated log, used for the main demo |
| `sample_auth_bad.log` | Same log with malformed lines added, to test error handling |

## How to run

Requires Python 3.8+ and nothing else (standard library only).

```bash
# 1. Generate the sample logs
python generate_log.py                                   # -> sample_auth.log
python generate_log.py --with-bad-lines -o sample_auth_bad.log

# 2. Check a log
python check_log.py sample_auth.log

# 3. Try the error handling
python check_log.py does_not_exist.log
python check_log.py sample_auth_bad.log
```

## Log format

One event per line:

```
2026-12-18 09:14:02 LOGIN_FAILED user=sara.khan ip=198.51.100.12
2026-12-18 09:14:20 LOGIN_SUCCESS user=sara.khan ip=198.51.100.12
```

## What the checker flags

Thresholds are constants at the top of `check_log.py`.

| Rule | Default | Why |
|---|---|---|
| Failures from one IP (total) | more than 5 | One address hammering the login |
| Failures against one user inside a time window | more than 5 in 120 s | Someone guessing one account's password. A time window is used so a member's occasional typos spread across a day never add up to a false alarm |
| Burst of failures from one IP | 5 in 120 s | Real people type slowly; scripts do not |
| Success after many failures | more than 5 earlier failures from that IP | The attacker may have **guessed the password** |

## Output

### Normal run: `python check_log.py sample_auth.log`

```text
=== Suspicious lines ===
[FLAGGED] line 1: 2026-12-18 02:11:00 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5)
[FLAGGED] line 2: 2026-12-18 02:11:04 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5)
[FLAGGED] line 3: 2026-12-18 02:11:06 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5)
[FLAGGED] line 4: 2026-12-18 02:11:09 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5)
[FLAGGED] line 5: 2026-12-18 02:11:13 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); burst: 5 failures from 203.0.113.45 within 120s
[FLAGGED] line 6: 2026-12-18 02:11:16 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 6 failed logins within 120s (threshold 5); burst: 6 failures from 203.0.113.45 within 120s
[FLAGGED] line 7: 2026-12-18 02:11:19 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 7 failed logins within 120s (threshold 5); burst: 7 failures from 203.0.113.45 within 120s
[FLAGGED] line 8: 2026-12-18 02:11:22 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 8 failed logins within 120s (threshold 5); burst: 8 failures from 203.0.113.45 within 120s
[FLAGGED] line 9: 2026-12-18 02:11:24 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 9 failed logins within 120s (threshold 5); burst: 9 failures from 203.0.113.45 within 120s
[FLAGGED] line 10: 2026-12-18 02:11:26 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 10 failed logins within 120s (threshold 5); burst: 10 failures from 203.0.113.45 within 120s
[FLAGGED] line 11: 2026-12-18 02:11:29 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 11 failed logins within 120s (threshold 5); burst: 11 failures from 203.0.113.45 within 120s
[FLAGGED] line 12: 2026-12-18 02:11:34 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 12 failed logins within 120s (threshold 5); burst: 12 failures from 203.0.113.45 within 120s
[FLAGGED] line 13: 2026-12-18 02:11:40 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 13 failed logins within 120s (threshold 5); burst: 13 failures from 203.0.113.45 within 120s
[FLAGGED] line 14: 2026-12-18 02:11:42 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 14 failed logins within 120s (threshold 5); burst: 14 failures from 203.0.113.45 within 120s
[FLAGGED] line 15: 2026-12-18 02:11:47 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 15 failed logins within 120s (threshold 5); burst: 15 failures from 203.0.113.45 within 120s
[FLAGGED] line 16: 2026-12-18 02:11:52 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 16 failed logins within 120s (threshold 5); burst: 16 failures from 203.0.113.45 within 120s
[FLAGGED] line 17: 2026-12-18 02:11:58 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 17 failed logins within 120s (threshold 5); burst: 17 failures from 203.0.113.45 within 120s
[FLAGGED] line 18: 2026-12-18 02:12:01 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 18 failed logins within 120s (threshold 5); burst: 18 failures from 203.0.113.45 within 120s
[FLAGGED] line 19: 2026-12-18 02:12:06 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 19 failed logins within 120s (threshold 5); burst: 19 failures from 203.0.113.45 within 120s
[FLAGGED] line 20: 2026-12-18 02:12:11 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 20 failed logins within 120s (threshold 5); burst: 20 failures from 203.0.113.45 within 120s
[FLAGGED] line 21: 2026-12-18 02:12:16 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 21 failed logins within 120s (threshold 5); burst: 21 failures from 203.0.113.45 within 120s
[FLAGGED] line 22: 2026-12-18 02:12:19 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 22 failed logins within 120s (threshold 5); burst: 22 failures from 203.0.113.45 within 120s
[FLAGGED] line 23: 2026-12-18 02:12:22 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 23 failed logins within 120s (threshold 5); burst: 23 failures from 203.0.113.45 within 120s
[FLAGGED] line 24: 2026-12-18 02:12:24 LOGIN_FAILED user=ali.raza ip=203.0.113.45
          Reason: IP 203.0.113.45 had 24 failed logins in total (threshold 5); user 'ali.raza' had 24 failed logins within 120s (threshold 5); burst: 24 failures from 203.0.113.45 within 120s
[FLAGGED] line 25: 2026-12-18 02:12:26 LOGIN_SUCCESS user=ali.raza ip=203.0.113.45
          Reason: SUCCESS after 24 failures from 203.0.113.45: account 'ali.raza' may be compromised

=== Failed attempts per IP (top 3) ===
203.0.113.45     24
198.51.100.11    3
198.51.100.18    2

=== Failed attempts per user (top 3) ===
ali.raza         25
usman.tariq      3
hina.malik       2

=== Summary ===
Valid lines read : 189
Malformed skipped: 0
Blank lines      : 0
Lines flagged    : 25
Suspect IPs      : 203.0.113.45
```

### Missing file: `python check_log.py nope.log`

```text
Error: log file 'nope.log' not found. Check the path and try again.
```

### Malformed lines: `python check_log.py sample_auth_bad.log`

```text
Warning: line 46 is malformed, skipped: '2026-13-45 99:99:99 LOGIN_FAILED user=bilal.ahmed ip=198.51.'
Warning: line 58 is malformed, skipped: '2026-12-18 09:14:02 LOGIN_FAILED user=sara.khan'
Warning: line 111 is malformed, skipped: 'this line is garbage and has no structure'
Warning: line 180 is malformed, skipped: '2026-12-18 10:02:11 LOGIN_MAYBE user=hina.malik ip=198.51.10'
...(flagged lines identical to the normal run)...

=== Summary ===
Valid lines read : 189
Malformed skipped: 4
Blank lines      : 1
Lines flagged    : 25
Suspect IPs      : 203.0.113.45
```

The script prints a warning for each bad line, skips it and keeps going. It never
crashes. A missing file, a folder, a permission problem and an empty log all give a
clear message instead of a traceback.

## What the pattern means for IronPulse

At **02:11 in the morning**, one IP address (`203.0.113.45`) tried to log in to the
account `ali.raza` **24 times in about 85 seconds**, a new attempt every 2 to 6
seconds. No human types that fast, so this is an automated **brute-force attack**:
a program trying one password after another until one works.

The last line is the dangerous one: a **`LOGIN_SUCCESS` from the same IP, for the
same account, right after the failures**. That means the attacker very likely
guessed the password and is now inside Ali's account, where they could see personal
details, change the membership, or cancel or book classes.

By contrast, the occasional single failure from other members (a typo followed by a
success a few seconds later) is normal and is **not** flagged.

### Recommended fixes for IronPulse's developers

1. **Rate limiting / account lockout**: slow down or temporarily lock an account
   after a few failed attempts (for example 5 failures, then a 15-minute pause).
2. **Multi-factor authentication (MFA)**: a guessed password alone should not be
   enough to get in.
3. **CAPTCHA** after repeated failures to stop scripts.
4. **Alerting**: email the member and notify staff on a success after many failures.
5. **Strong password rules** and a check against lists of leaked passwords.
6. **Log reviews**: run a checker like this one on a schedule.

## Limitations

- Attackers can **rotate IP addresses** (or spread guesses across many accounts, called
  password spraying), so per-IP counting alone will not catch everything. The
  per-user rule helps, but a slow attack under the thresholds would still pass.
- Thresholds are simple fixed numbers; a real system should tune them to normal
  traffic.
- The script reads one file at a time and keeps it in memory, which is fine for a
  small portal log but not for very large logs.
