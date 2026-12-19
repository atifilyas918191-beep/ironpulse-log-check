#!/usr/bin/env python3
"""Generate a fake IronPulse auth log: normal logins plus ONE brute-force attack.

All usernames and IPs are made up. IPs come from the documentation-only ranges
(RFC 5737), so no real address ever appears in the log.

Usage:
    python generate_log.py                         # writes sample_auth.log
    python generate_log.py --with-bad-lines        # also adds malformed lines
    python generate_log.py -o other.log --seed 7
"""
import argparse
import random
from datetime import datetime, timedelta

MEMBERS = [
    "sara.khan", "ali.raza", "hina.malik", "bilal.ahmed", "zoya.farooq",
    "usman.tariq", "ayesha.noor", "hamza.iqbal", "mariam.shah", "daniyal.butt",
    "fatima.zahid", "omar.siddiqui", "noor.fatima", "kamran.ali", "laiba.aslam",
]
MEMBER_IPS = [f"198.51.100.{n}" for n in range(10, 40)]  # normal member IPs
ATTACKER_IP = "203.0.113.45"                              # the attacker
TARGET_USER = "ali.raza"                                  # the account being guessed

BAD_LINES = [
    "this line is garbage and has no structure",
    "2026-12-18 09:14:02 LOGIN_FAILED user=sara.khan",          # missing ip
    "2026-13-45 99:99:99 LOGIN_FAILED user=bilal.ahmed ip=198.51.100.12",  # bad date
    "2026-12-18 10:02:11 LOGIN_MAYBE user=hina.malik ip=198.51.100.14",    # bad event
]


def fmt(ts, event, user, ip):
    return f"{ts:%Y-%m-%d %H:%M:%S} {event} user={user} ip={ip}"


def build_events(rng):
    start = datetime(2026, 12, 18, 6, 0, 0)
    events = []

    # 1) Normal traffic spread over the day: mostly successes, rare typos.
    for _ in range(150):
        ts = start + timedelta(seconds=rng.randint(0, 16 * 3600))
        user = rng.choice(MEMBERS)
        ip = rng.choice(MEMBER_IPS)
        if rng.random() < 0.08:  # occasional single typo
            events.append((ts, "LOGIN_FAILED", user, ip))
            # members usually retry and succeed a few seconds later
            events.append((ts + timedelta(seconds=rng.randint(5, 20)),
                           "LOGIN_SUCCESS", user, ip))
        else:
            events.append((ts, "LOGIN_SUCCESS", user, ip))

    # 2) The brute-force pattern: one IP, one account, many fast failures,
    #    then a success at the end (password guessed).
    attack_start = datetime(2026, 12, 18, 2, 11, 0)  # middle of the night
    ts = attack_start
    for _ in range(24):
        events.append((ts, "LOGIN_FAILED", TARGET_USER, ATTACKER_IP))
        ts += timedelta(seconds=rng.randint(2, 6))
    events.append((ts, "LOGIN_SUCCESS", TARGET_USER, ATTACKER_IP))

    events.sort(key=lambda e: e[0])
    return events


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-o", "--output", default="sample_auth.log")
    p.add_argument("--seed", type=int, default=42, help="same seed = same log")
    p.add_argument("--with-bad-lines", action="store_true",
                   help="insert malformed lines to test error handling")
    args = p.parse_args()

    rng = random.Random(args.seed)
    lines = [fmt(*e) for e in build_events(rng)]

    if args.with_bad_lines:
        for bad in BAD_LINES:
            lines.insert(rng.randint(0, len(lines)), bad)
        lines.insert(rng.randint(0, len(lines)), "")  # a blank line too

    with open(args.output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} lines to {args.output}")


if __name__ == "__main__":
    main()
