#!/usr/bin/env python3
"""Replays the sample Google Workspace events into a LAB Wazuh manager, as if gcp-pubsub had pulled them.

Run it ON the manager (or in the manager container), as root, never on a production manager: the events become
real alerts in wazuh-alerts-*. It writes each line to analysisd's queue socket with the header the gcp-pubsub
module uses, so the events take the same decode path as the module's own.

    sudo /var/ossec/framework/python/bin/python3 replay_samples.py google_workspace_k12_demo.jsonl
    sudo /var/ossec/framework/python/bin/python3 replay_samples.py google_workspace_k12_demo.jsonl --delay 0.5

The events' own timestamps are moved so the story ends now; Wazuh stamps each alert with the time it got the
event, so the frequency rules (spray, brute force, consent phishing waves) fire whatever --delay is.
"""
import argparse
import datetime as dt
import json
import socket
import sys
import time

QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
HEADER = "1:Wazuh-GCloud:"          # what Wazuh's gcp-pubsub module sends its events under


def parse(ts):
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("file")
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between events (default 0.2)")
    args = ap.parse_args()

    with open(args.file) as fh:
        events = [json.loads(line) for line in fh if line.strip()]
    if not events:
        sys.exit("no events in %s" % args.file)
    last = max(parse(e["gcp"]["timestamp"]) for e in events)
    shift = dt.datetime.now(dt.timezone.utc) - last

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.connect(QUEUE_SOCKET)
    for e in events:
        g = e["gcp"]
        new = (parse(g["timestamp"]) + shift).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        g["timestamp"] = g["receiveTimestamp"] = new
        sock.send((HEADER + json.dumps(e, separators=(",", ":"))).encode("utf-8"))
        time.sleep(args.delay)
    sock.close()
    print("sent %d events to %s" % (len(events), QUEUE_SOCKET))


if __name__ == "__main__":
    main()
