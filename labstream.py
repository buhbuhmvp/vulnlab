#!/usr/bin/env python3
"""labstream - attach a running tool's live output to the VulnLab live stream.

VulnLab (vulnlab.py) shows a live feed of everything that happens to it. This
script is the other half: it runs a command, reads its output line by line, and
publishes each line to the lab as it appears - so you can watch a scan against
the lab in the browser, live, instead of scrolling a console afterwards.

Usage
-----
  # run a scanner against the lab and stream what it says
  python labstream.py --source bbh -- python ../BugBountyHunter/BBH.py cli \\
      http://127.0.0.1:8138/ --no-video --no-shots --no-h1 --no-validation

  # stream a log file that another tool is already writing
  python labstream.py --source mytool --tail scan.log

  # anything that prints to stdout, piped in
  mytool --scan http://127.0.0.1:8138/ | python labstream.py --source mytool --stdin

  # see what would be sent, without a lab running
  python labstream.py --source bbh --dry-run -- python BBH.py cli <url>

Notes
-----
* It only ever talks to a lab URL you pass in, and it publishes TEXT. It does
  not modify the tool it runs, and it does not touch the tool's files.
* The lab binds to 127.0.0.1, so this only works on the machine running it.
* If the lab is not reachable the script says so and exits non-zero rather
  than silently swallowing a scan.
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

DEFAULT_LAB = "http://127.0.0.1:8138"

SEV = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def classify(line):
    """Give a line a kind so the panel can colour it. Teaching aid, not parsing."""
    u = line.upper()
    if any((" %s" % s) in u or u.startswith(s) for s in SEV):
        return "finding"
    if line.startswith("ERROR") or "traceback" in line.lower() or "failed" in line.lower():
        return "error"
    if "http://" in line or "https://" in line or "scanning" in line.lower() \
            or "crawl" in line.lower() or "probe" in line.lower():
        return "scan"
    return "note"


class Publisher:
    """Bathes lines to the lab's /ingest, with the lab's health checked once."""

    def __init__(self, lab, source, dry_run=False, batch=1, verbose=False):
        self.lab = lab.rstrip("/")
        self.source = source
        self.dry_run = dry_run
        self.batch = max(1, batch)
        self.verbose = verbose
        self.buf = []
        self.sent = 0
        self.failed = 0
        self._warned = False
        self._lock = threading.Lock()

    def health(self):
        if self.dry_run:
            return True, "dry run"
        try:
            with urllib.request.urlopen(self.lab + "/events", timeout=4) as r:
                return r.status == 200, "ok"
        except Exception as e:
            return False, str(e)

    def add(self, line):
        line = line.rstrip("\r\n")
        if not line.strip():
            return
        with self._lock:
            self.buf.append({"source": self.source, "kind": classify(line), "text": line[:2000]})
            if len(self.buf) >= self.batch:
                self.flush()
        if self.verbose:
            print("  -> %s" % line[:160])

    def flush(self):
        with self._lock:
            if not self.buf:
                return
            items, self.buf = self.buf, []
        if self.dry_run:
            for it in items:
                print("[dry-run] %s/%s  %s" % (it["source"], it["kind"], it["text"][:150]))
            self.sent += len(items)
            return
        try:
            req = urllib.request.Request(
                self.lab + "/ingest", data=json.dumps(items).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=6) as r:
                json.loads(r.read().decode() or "{}")
            self.sent += len(items)
        except Exception as e:
            self.failed += len(items)
            if not self._warned:
                # Warn once, then keep trying: a lab restart should not kill the scan.
                print("[!] could not publish to %s (%s) - still running the tool"
                      % (self.lab, str(e)[:100]), file=sys.stderr)
                self._warned = True


def pump_stream(fh, pub, echo=False, lock=None):
    for line in fh:
        if echo:
            if lock:
                with lock:
                    sys.stdout.write(line)
                    sys.stdout.flush()
            else:
                sys.stdout.write(line)
                sys.stdout.flush()
        pub.add(line)
    pub.flush()


def run_command(cmd, pub, echo=True):
    """Run `cmd`, streaming both of its output pipes live. Returns its exit code."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, bufsize=1, errors="replace")
    lock = threading.Lock()
    t_out = threading.Thread(target=pump_stream, args=(proc.stdout, pub, echo, lock),
                             daemon=True)
    t_err = threading.Thread(target=pump_stream, args=(proc.stderr, pub, echo, lock),
                             daemon=True)
    t_out.start()
    t_err.start()
    proc.wait()
    t_out.join(timeout=5)
    t_err.join(timeout=5)
    return proc.returncode


def tail_file(path, pub, echo=True):
    """Follow a file the way `tail -f` does, publishing new lines."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        fh.seek(0, os.SEEK_END)
        while True:
            line = fh.readline()
            if not line:
                time.sleep(0.4)
                continue
            if echo:
                sys.stdout.write(line)
                sys.stdout.flush()
            pub.add(line)


def stdin_mode(pub, echo=True):
    for line in sys.stdin:
        if echo:
            sys.stdout.write(line)
            sys.stdout.flush()
        pub.add(line)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="labstream",
        description="Publish a running tool's output to the VulnLab live stream.")
    ap.add_argument("--lab", default=os.environ.get("VULNLAB_URL", DEFAULT_LAB),
                    help="lab base URL (default %s)" % DEFAULT_LAB)
    ap.add_argument("--source", default="tool",
                    help="name shown in the stream (e.g. bbh)")
    ap.add_argument("--stdin", action="store_true", help="read from stdin")
    ap.add_argument("--tail", metavar="FILE", help="follow a log file")
    ap.add_argument("--batch", type=int, default=1, help="lines per publish (default 1)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print what would be sent; no lab needed")
    ap.add_argument("--quiet", action="store_true", help="do not echo tool output")
    ap.add_argument("--no-check", action="store_true",
                    help="skip the up-front lab reachability check")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="-- command to run (everything after --)")
    args = ap.parse_args(argv)

    cmd = [a for a in args.cmd if a != "--"]
    if not (args.stdin or args.tail or cmd):
        ap.print_help()
        print("\nNothing to do: pass a command after --, or --tail FILE, or --stdin.")
        return 2

    pub = Publisher(args.lab, args.source, dry_run=args.dry_run,
                    batch=args.batch, verbose=False)

    if not args.no_check and not args.dry_run:
        ok, why = pub.health()
        if not ok:
            print("[!] VulnLab is not answering at %s (%s)" % (args.lab, why), file=sys.stderr)
            print("    start it first:  python vulnlab.py", file=sys.stderr)
            print("    (or use --dry-run to see what would be streamed)", file=sys.stderr)
            return 3
        print("[+] streaming to %s as '%s'" % (args.lab, args.source))
        print("    watch it live:  %s/live" % args.lab)

    started = time.time()
    rc = 0
    try:
        if args.tail:
            print("[+] following %s (Ctrl+C to stop)" % args.tail)
            tail_file(args.tail, pub, echo=not args.quiet)
        elif args.stdin:
            stdin_mode(pub, echo=not args.quiet)
        else:
            print("[+] running: %s" % " ".join(cmd))
            rc = run_command(cmd, pub, echo=not args.quiet)
    except KeyboardInterrupt:
        print("\n[+] stopped")
    finally:
        pub.flush()

    print("[+] done in %.1fs - %d line(s) streamed, %d failed, tool exit code %s"
          % (time.time() - started, pub.sent, pub.failed, rc if cmd else "-"))
    return 1 if pub.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
