"""Send events from an eve.json file to the NetSentinel API.

Run from the repo root:
    python -m sensor.push --events backend/tests/fixtures/eve_portscan.json
"""
import argparse
import sys

import httpx

from sensor import config
from sensor.eve_parser import parse_eve_file

BATCH_SIZE = 500   # the API accepts at most 1000 events per request


def main() -> None:
    ap = argparse.ArgumentParser(description="Push Suricata events to the API")
    ap.add_argument("--events", required=True, help="path to an eve.json file")
    args = ap.parse_args()

    if not config.SENSOR_KEY:
        sys.exit("SENSOR_KEY is not set. Set it in this terminal first.")

    events, skipped = parse_eve_file(args.events)
    print(f"Read {len(events)} events, skipped {skipped} lines")
    if not events:
        return

    url = config.API_URL.rstrip("/") + "/api/v1/events/ingest"
    stored = alerts = 0
    for i in range(0, len(events), BATCH_SIZE):
        r = httpx.post(url, json={"events": events[i:i + BATCH_SIZE]},
                       headers={"X-Sensor-Key": config.SENSOR_KEY}, timeout=30)
        if r.status_code != 200:
            sys.exit(f"API answered {r.status_code}: {r.text[:300]}")
        stored += r.json()["stored"]
        alerts += r.json()["alerts_created"]
    print(f"Stored {stored} events, created {alerts} new alerts")


if __name__ == "__main__":
    main()