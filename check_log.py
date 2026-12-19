#!/usr/bin/env python3
"""IronPulse auth-log checker: flags brute-force style login activity.

Usage:
    python check_log.py sample_auth.log

Expected line format:
    2026-12-18 09:14:02 LOGIN_FAILED user=sara.khan ip=203.0.113.45

Checks:
  1. Too many failures from one IP            (total count)
  2. Too many failures against one username   (inside a time window,
     so old typos spread over a day do not add up)
  3. Burst of failures from one IP in a short window
  4. A successful login from an IP that had many failures just before
"""
import re
import sys
import argparse
from collections import defaultdict, deque
from datetime import datetime, timedelta

# ---- Thresholds (change these to tune sensitivity) -------------------------
MAX_FAILS_PER_IP = 5          # total failures from one IP
MAX_FAILS_PER_USER = 5        # failures against one username inside the window
BURST_FAILS = 5               # this many failures from one IP ...
BURST_WINDOW_SECONDS = 120    # ... inside this many seconds = burst
# ----------------------------------------------------------------------------

LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<event>LOGIN_FAILED|LOGIN_SUCCESS) "
    r"user=(?P<user>[\w.\-]+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s*$"
)


def parse_line(line):
    """Return a dict for a valid line, or None if it does not match."""
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%Y-%m-%d %H:%M:%S")
    except ValueError:  # matches the shape but is not a real date/time
        return None
    return {"ts": ts, "event": m["event"], "user": m["user"],
            "ip": m["ip"], "raw": line.strip()}


def read_log(path):
    """Read the file. Returns (entries, malformed_count, blank_count).
    Raises FileNotFoundError / PermissionError for the caller to report."""
    entries, malformed, blank = [], 0, 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, start=1):
            if not line.strip():
                blank += 1
                continue
            entry = parse_line(line)
            if entry is None:
                malformed += 1
                print(f"Warning: line {number} is malformed, skipped: "
                      f"{line.strip()[:60]!r}")
                continue
            entry["lineno"] = number
            entries.append(entry)
    return entries, malformed, blank


def analyse(entries):
    """Return {lineno: [reasons]} for every suspicious entry."""
    fails_by_ip = defaultdict(int)
    fails_by_user = defaultdict(int)
    for e in entries:
        if e["event"] == "LOGIN_FAILED":
            fails_by_ip[e["ip"]] += 1
            fails_by_user[e["user"]] += 1

    flags = defaultdict(list)
    window = timedelta(seconds=BURST_WINDOW_SECONDS)
    recent = defaultdict(deque)      # ip -> timestamps of recent failures
    recent_user = defaultdict(deque) # user -> timestamps of recent failures
    running_fails = defaultdict(int) # ip -> failures seen so far

    for e in sorted(entries, key=lambda x: x["ts"]):
        ip, user, n = e["ip"], e["user"], e["lineno"]

        if e["event"] == "LOGIN_FAILED":
            running_fails[ip] += 1
            q = recent[ip]
            q.append(e["ts"])
            while q and e["ts"] - q[0] > window:
                q.popleft()
            qu = recent_user[user]
            qu.append(e["ts"])
            while qu and e["ts"] - qu[0] > window:
                qu.popleft()

            if fails_by_ip[ip] > MAX_FAILS_PER_IP:
                flags[n].append(f"IP {ip} had {fails_by_ip[ip]} failed logins "
                                f"in total (threshold {MAX_FAILS_PER_IP})")
            if len(qu) > MAX_FAILS_PER_USER:
                flags[n].append(f"user '{user}' had {len(qu)} failed logins "
                                f"within {BURST_WINDOW_SECONDS}s "
                                f"(threshold {MAX_FAILS_PER_USER})")
            if len(q) >= BURST_FAILS:
                flags[n].append(f"burst: {len(q)} failures from {ip} within "
                                f"{BURST_WINDOW_SECONDS}s")
        else:  # LOGIN_SUCCESS
            if running_fails[ip] > MAX_FAILS_PER_IP:
                flags[n].append(f"SUCCESS after {running_fails[ip]} failures "
                                f"from {ip}: account '{user}' may be "
                                f"compromised")
    return flags, fails_by_ip, fails_by_user


def main():
    parser = argparse.ArgumentParser(description="Flag brute-force patterns "
                                     "in an IronPulse auth log.")
    parser.add_argument("logfile", help="path to the auth log")
    args = parser.parse_args()

    try:
        entries, malformed, blank = read_log(args.logfile)
    except FileNotFoundError:
        print(f"Error: log file '{args.logfile}' not found. "
              f"Check the path and try again.")
        return 1
    except PermissionError:
        print(f"Error: no permission to read '{args.logfile}'.")
        return 1
    except IsADirectoryError:
        print(f"Error: '{args.logfile}' is a folder, not a log file.")
        return 1

    if not entries:
        print("No valid log lines found. Nothing to check.")
        return 1

    flags, fails_by_ip, fails_by_user = analyse(entries)
    by_line = {e["lineno"]: e for e in entries}

    print("\n=== Suspicious lines ===")
    for n in sorted(flags):
        e = by_line[n]
        print(f"[FLAGGED] line {n}: {e['raw']}")
        print(f"          Reason: {'; '.join(flags[n])}")

    print("\n=== Failed attempts per IP (top 3) ===")
    for ip, c in sorted(fails_by_ip.items(), key=lambda x: -x[1])[:3]:
        print(f"{ip:<16} {c}")
    print("\n=== Failed attempts per user (top 3) ===")
    for u, c in sorted(fails_by_user.items(), key=lambda x: -x[1])[:3]:
        print(f"{u:<16} {c}")

    print("\n=== Summary ===")
    print(f"Valid lines read : {len(entries)}")
    print(f"Malformed skipped: {malformed}")
    print(f"Blank lines      : {blank}")
    print(f"Lines flagged    : {len(flags)}")
    ips = sorted({e['ip'] for n in flags for e in [by_line[n]]
                  if e['event'] == 'LOGIN_FAILED'})
    if ips:
        print(f"Suspect IPs      : {', '.join(ips)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
