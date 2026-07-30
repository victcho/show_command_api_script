#!/usr/bin/env python3
"""
Secure Meraki Show CLI API client.
Usage:
    python3 show_cli.py --serial Q234-ABCD-5678 --commands "show version" "show interfaces"
    python3 show_cli.py --prompt-api-key --serial Q234-ABCD-5678 --commands "show version"
    python3 show_cli.py --serial Q234-ABCD-5678 --id 1284392014819   # poll existing job
    python3 show_cli.py --serial Q234-ABCD-5678 --provision-only     # provision only, no show
    python3 show_cli.py --action-batch --organization-id 123456 \
        --serials Q234-ABCD-5678 Q234-ABCD-9012 --commands "show version"
    python3 show_cli.py --action-batch --organization-id 123456 \
        --serial-file serials.txt --commands "show version" "show interfaces"
    python3 show_cli.py --serial Q234-ABCD-5678 --organization-id 123456 \
        --commands "show version" "show interfaces" "show clock" \
        "show inventory" "show processes" "show logging"  # auto-batched
    python3 show_cli.py --organization-id 123456 --batch-id 987654   # resume an action batch
"""

import argparse
import getpass
import os
import re
import sys
import time
import json
import urllib.request
import urllib.error

BASE_URL = "https://api.meraki.com/api/v1"
POLL_INTERVAL = 2    # seconds between provision/action-batch status checks
POLL_TIMEOUT  = 300  # max seconds to wait for completion
SHOW_SCHEDULED_POLL_DELAY = 30
SHOW_POLL_INTERVAL = 5
MAX_COMMANDS_PER_SHOW = 5
SHOW_REQUEST_INTERVAL = 60
MAX_ACTIONS_PER_BATCH = 100
MAX_SYNCHRONOUS_ACTIONS = 20
DEFAULT_ACTION_BATCH_SIZE = 20  # Matches the Show CLI organization burst limit.
DEBUG = False
REDACTED = "<redacted>"
SENSITIVE_FIELD_RE = re.compile(
    r"(api[-_]?key|authorization|credential|password|secret|signature|"
    r"token|s3url|cookie)",
    re.IGNORECASE,
)


def redact_sensitive(value):
    """Return a copy safe for debug output without credentials or signed URLs."""
    if isinstance(value, dict):
        return {
            key: (
                REDACTED
                if SENSITIVE_FIELD_RE.search(str(key))
                else redact_sensitive(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_sensitive(item) for item in value)
    return value


def remove_known_secret(value, secret):
    """Remove an exact credential from data before it can reach normal output."""
    if isinstance(value, dict):
        return {
            key: remove_known_secret(item, secret)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [remove_known_secret(item, secret) for item in value]
    if isinstance(value, tuple):
        return tuple(remove_known_secret(item, secret) for item in value)
    if isinstance(value, str) and secret:
        return value.replace(str(secret), REDACTED)
    return value


def redact_text(text, *secrets):
    """Redact known secrets and common credential-bearing URL parameters."""
    safe_text = str(text)
    for secret in secrets:
        if secret:
            safe_text = safe_text.replace(str(secret), REDACTED)
    safe_text = re.sub(
        r"(?i)(X-Cisco-Meraki-API-Key\s*[:=]\s*)[^\s,}]+",
        rf"\1{REDACTED}",
        safe_text,
    )
    safe_text = re.sub(
        r"(?i)([?&](?:api[-_]?key|token|signature|"
        r"X-Amz-(?:Credential|Signature|Security-Token))=)[^&\s]+",
        rf"\1{REDACTED}",
        safe_text,
    )
    return safe_text


def format_elapsed(seconds):
    """Format an elapsed duration as HH:MM:SS."""
    total_seconds = max(0, int(seconds))
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def render_status(status, status_since, *, indent="  ", changed=False, finish=False):
    """Render a live status timer without filling the terminal with duplicate lines."""
    elapsed = format_elapsed(time.monotonic() - status_since)
    line = f"{indent}status: {status:<10} elapsed: {elapsed}"

    if sys.stdout.isatty():
        # Clear and redraw the current terminal line. Add a newline only when
        # polling finishes so subsequent output starts on a clean line.
        print(f"\r\033[2K{line}", end="\n" if finish else "", flush=True)
    elif changed or finish:
        # Redirected output cannot redraw a line, so log only transitions.
        print(line, flush=True)


def wait_for_next_poll(
    status,
    status_since,
    deadline,
    *,
    indent="  ",
    interval=POLL_INTERVAL,
):
    """Update the elapsed timer once per second until the next API poll."""
    next_poll = min(time.monotonic() + interval, deadline)
    while time.monotonic() < next_poll:
        remaining = next_poll - time.monotonic()
        time.sleep(min(1, remaining))
        render_status(status, status_since, indent=indent)


def make_request(method, url, api_key, body=None):
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "X-Cisco-Meraki-API-Key": api_key,
            "Content-Type": "application/json",
        },
        method=method,
    )
    if DEBUG:
        print(f"[DEBUG] {method} {redact_text(url, api_key)}")
        if body:
            print(
                f"[DEBUG] Request body: "
                f"{redact_text(json.dumps(redact_sensitive(body), indent=2), api_key)}"
            )
    try:
        with urllib.request.urlopen(req) as resp:
            raw = resp.read()
            status = resp.status
            response_body = remove_known_secret(json.loads(raw), api_key)
            if DEBUG:
                print(
                    f"[DEBUG] Response {status}: "
                    f"{redact_text(json.dumps(redact_sensitive(response_body)), api_key)[:500]}"
                )
            return status, response_body
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            err_body = remove_known_secret(json.loads(raw), api_key)
        except Exception:
            err_body = {"raw": redact_text(raw.decode(), api_key)}
        if DEBUG:
            print(f"[DEBUG] HTTP {e.code} from {redact_text(url, api_key)}")
            print(
                f"[DEBUG] Response headers: "
                f"{redact_text(redact_sensitive(dict(e.headers)), api_key)}"
            )
            print(
                f"[DEBUG] Response body: "
                f"{redact_text(json.dumps(redact_sensitive(err_body)), api_key)[:500]}"
            )
        return e.code, err_body
    except urllib.error.URLError as e:
        safe_reason = redact_text(e.reason, api_key)
        if DEBUG:
            print(f"[DEBUG] URLError: {safe_reason}")
        print(f"Connection error: {safe_reason}")
        sys.exit(1)


def fetch_s3_output(s3_url):
    try:
        req = urllib.request.Request(s3_url)
        with urllib.request.urlopen(req) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception as e:
        return f"[Failed to fetch S3 output: {redact_text(e)}]"


def get_errors(body):
    """Return a consistent list of API errors."""
    if isinstance(body, dict):
        errors = body.get("errors")
        if isinstance(errors, list):
            return errors
        if errors is not None:
            return [errors]
    return [body]


def read_serial_file(path):
    """Read device serials separated by lines, commas, or whitespace."""
    try:
        with open(path, encoding="utf-8") as serial_file:
            content = serial_file.read()
    except OSError as exc:
        print(f"Error reading serial file {path}: {exc}")
        sys.exit(1)

    return [value for value in re.split(r"[\s,]+", content.strip()) if value]


def unique_serials(serials):
    """De-duplicate serials without changing their submitted order."""
    return list(dict.fromkeys(serial.strip().upper() for serial in serials if serial.strip()))


def chunked(values, size):
    for index in range(0, len(values), size):
        yield values[index:index + size]


def wait_for_show_request_window(serials, last_submitted):
    """Honor the beta endpoint's one-request-per-60-seconds device limit."""
    now = time.monotonic()
    wait_seconds = max(
        (
            SHOW_REQUEST_INTERVAL - (now - last_submitted[serial])
            for serial in serials
            if serial in last_submitted
        ),
        default=0,
    )
    if wait_seconds <= 0:
        return

    deadline = now + wait_seconds
    print(
        f"  Waiting for the per-device {SHOW_REQUEST_INTERVAL}-second "
        f"Show CLI request window..."
    )
    while time.monotonic() < deadline:
        remaining = max(0, int(deadline - time.monotonic() + 0.999))
        if sys.stdout.isatty():
            print(
                f"\r\033[2K    next submission in: {format_elapsed(remaining)}",
                end="",
                flush=True,
            )
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    if sys.stdout.isatty():
        print("\r\033[2K    request window available", flush=True)


# ---------------------------------------------------------------------------
# Provision
# ---------------------------------------------------------------------------

def provision(serial, api_key):
    """Ensure the device has MERAKI_PRIVATE_CA trustpoint installed."""
    url = f"{BASE_URL}/devices/{serial}/liveTools/cli/provision"
    print(f"Provisioning device {serial}...")
    if DEBUG:
        print(f"POST {url}")

    status, body = make_request("POST", url, api_key)

    if status == 201:
        provision_id = body.get("provisionId") or body.get("id")
        print(f"  Provision job created — id: {provision_id}  status: {body.get('status')}")
        return provision_id
    elif status == 200:
        # Some implementations return 200 if already provisioned
        print("  Device already provisioned.")
        return None
    else:
        errors = body.get("errors", [body])
        print(f"  Provision error {status}: {errors}")
        sys.exit(1)


def poll_provision(serial, provision_id, api_key):
    url = f"{BASE_URL}/devices/{serial}/liveTools/cli/provision/{provision_id}"
    print(f"  Polling provision job...")

    deadline = time.monotonic() + POLL_TIMEOUT
    last_status = None
    status_since = time.monotonic()

    while time.monotonic() < deadline:
        status, body = make_request("GET", url, api_key)

        if status != 200:
            errors = body.get("errors", [body])
            print(f"  Provision poll error {status}: {errors}")
            sys.exit(1)

        job_status = body.get("status", "unknown")
        changed = job_status != last_status
        if changed:
            # Freeze the previous live status on its own line before starting
            # the timer for the new status on the next line.
            if last_status is not None and sys.stdout.isatty():
                render_status(last_status, status_since, indent="    ", finish=True)
            last_status = job_status
            status_since = time.monotonic()
        finished = job_status in ("complete", "failed")
        render_status(
            job_status,
            status_since,
            indent="    ",
            changed=changed,
            finish=finished,
        )

        if job_status == "complete":
            print("  Provision complete.\n")
            return
        elif job_status == "failed":
            errors = body.get("errors", [])
            print(f"  Provision failed: {errors}")
            sys.exit(1)

        wait_for_next_poll(job_status, status_since, deadline, indent="    ")

    render_status(last_status or "unknown", status_since, indent="    ", finish=True)
    print(f"Timed out after {POLL_TIMEOUT}s waiting for provision to complete.")
    sys.exit(1)


def ensure_provisioned(serial, api_key):
    provision_id = provision(serial, api_key)
    if provision_id:
        poll_provision(serial, provision_id, api_key)


# ---------------------------------------------------------------------------
# Action batches
# ---------------------------------------------------------------------------

def build_show_action(serial, commands):
    """Build the action-batch representation of a Show CLI POST request."""
    return {
        "resource": f"/devices/{serial}/liveTools/cli/show",
        "operation": "create",
        "body": {"commands": commands},
    }


def enqueue_action_batch(
    organization_id,
    serials,
    commands,
    api_key,
    *,
    confirmed=True,
    synchronous=False,
):
    """Submit one native Meraki action batch containing Show CLI jobs."""
    if synchronous and len(serials) > MAX_SYNCHRONOUS_ACTIONS:
        print(
            f"Error: synchronous action batches support at most "
            f"{MAX_SYNCHRONOUS_ACTIONS} actions."
        )
        sys.exit(1)

    url = f"{BASE_URL}/organizations/{organization_id}/actionBatches"
    request_body = {
        "confirmed": confirmed,
        "synchronous": synchronous,
        "actions": [build_show_action(serial, commands) for serial in serials],
    }

    print(
        f"Submitting action batch with {len(serials)} device(s) "
        f"(confirmed={str(confirmed).lower()}, synchronous={str(synchronous).lower()})..."
    )
    status, body = make_request("POST", url, api_key, request_body)
    if status != 201:
        print(f"Action batch creation error {status}: {get_errors(body)}")
        sys.exit(1)

    batch_id = str(body.get("id", ""))
    if not batch_id:
        print(f"Action batch response did not include an id: {body}")
        sys.exit(1)

    batch_status = body.get("status", {})
    print(
        f"  Action batch created - id: {batch_id}  "
        f"completed: {batch_status.get('completed', False)}  "
        f"failed: {batch_status.get('failed', False)}"
    )
    return body


def poll_action_batch(organization_id, batch_id, api_key):
    """Wait for an action batch to enqueue all requested Show CLI jobs."""
    url = f"{BASE_URL}/organizations/{organization_id}/actionBatches/{batch_id}"
    print(f"  Polling action batch {batch_id}...")

    deadline = time.monotonic() + POLL_TIMEOUT
    status_since = time.monotonic()
    state = "processing"

    while time.monotonic() < deadline:
        status, body = make_request("GET", url, api_key)
        if status != 200:
            print(f"Action batch poll error {status}: {get_errors(body)}")
            sys.exit(1)

        if not body.get("confirmed", True):
            print(
                f"  Action batch {batch_id} is unconfirmed. Confirm it through the API "
                f"before polling for Show CLI jobs."
            )
            return body

        batch_status = body.get("status", {})
        completed = bool(batch_status.get("completed"))
        failed = bool(batch_status.get("failed"))
        new_state = "failed" if failed else "complete" if completed else "processing"
        changed = new_state != state
        if changed:
            if sys.stdout.isatty():
                render_status(state, status_since, indent="    ", finish=True)
            state = new_state
            status_since = time.monotonic()

        render_status(
            state,
            status_since,
            indent="    ",
            changed=changed,
            finish=completed or failed,
        )

        if completed or failed:
            return body

        wait_for_next_poll(state, status_since, deadline, indent="    ")

    render_status(state, status_since, indent="    ", finish=True)
    print(f"Timed out after {POLL_TIMEOUT}s waiting for action batch {batch_id}.")
    sys.exit(1)


def extract_show_jobs(batch_body):
    """Map action-batch created resources back to device serials and showIds."""
    actions = batch_body.get("actions", [])
    batch_status = batch_body.get("status", {})
    resources = batch_status.get("createdResources", []) or []

    action_serials = []
    for action in actions:
        match = re.search(r"/devices/([^/]+)/liveTools/cli/show/?$", action.get("resource", ""))
        if match:
            action_serials.append(match.group(1).upper())

    jobs = []
    seen = set()
    for index, resource in enumerate(resources):
        uri = resource.get("uri", "")
        match = re.search(
            r"/devices/([^/]+)/liveTools/cli/show/([^/?]+)",
            uri,
        )
        if match:
            serial, show_id = match.group(1).upper(), match.group(2)
        else:
            show_id = str(resource.get("id", ""))
            # Order-based mapping is safe only when every action created a
            # resource. With partial failures, require the URI to identify the
            # device rather than risk polling a showId against the wrong serial.
            serial = (
                action_serials[index]
                if len(resources) == len(action_serials) and index < len(action_serials)
                else ""
            )

        if serial and show_id and (serial, show_id) not in seen:
            jobs.append((serial, show_id))
            seen.add((serial, show_id))

    return jobs


def report_action_batch_errors(batch_body):
    batch_status = batch_body.get("status", {})
    errors = batch_status.get("errors", []) or []
    if errors:
        print("Action batch errors:")
        for error in errors:
            print(f"  - {error}")
    return errors


# ---------------------------------------------------------------------------
# Show
# ---------------------------------------------------------------------------

def enqueue_job(serial, commands, api_key):
    url = f"{BASE_URL}/devices/{serial}/liveTools/cli/show"
    print(f"POST {url}")
    print(f"Commands: {commands}\n")

    status, body = make_request("POST", url, api_key, {"commands": commands})

    if status == 201:
        print(f"Job created — showId: {body['showId']}  status: {body['status']}")
        return body["showId"]
    else:
        errors = body.get("errors", [body])
        # If trustpoint missing, auto-provision and retry once
        if any("trustpoint_precheck_failed" in str(e) for e in errors):
            print(f"  Trustpoint not found — provisioning device and retrying...")
            ensure_provisioned(serial, api_key)
            status, body = make_request("POST", url, api_key, {"commands": commands})
            if status == 201:
                print(f"Job created — showId: {body['showId']}  status: {body['status']}")
                return body["showId"]
            errors = body.get("errors", [body])
        print(f"Error {status}: {errors}")
        sys.exit(1)


def poll_job(serial, show_id, api_key):
    url = f"{BASE_URL}/devices/{serial}/liveTools/cli/show/{show_id}"
    print(f"\nPolling {url}")

    deadline = time.monotonic() + POLL_TIMEOUT
    last_status = None
    status_since = time.monotonic()
    scheduled_wait_complete = False

    while time.monotonic() < deadline:
        status, body = make_request("GET", url, api_key)

        if status != 200:
            errors = body.get("errors", [body])
            print(f"Error {status}: {errors}")
            sys.exit(1)

        job_status = body.get("status", "unknown")
        changed = job_status != last_status
        if changed:
            # Freeze the previous live status on its own line before starting
            # the timer for the new status on the next line.
            if last_status is not None and sys.stdout.isatty():
                render_status(last_status, status_since, finish=True)
            last_status = job_status
            status_since = time.monotonic()
        finished = job_status in ("complete", "failed")
        render_status(
            job_status,
            status_since,
            changed=changed,
            finish=finished,
        )

        if finished:
            return body

        if job_status == "scheduled" and not scheduled_wait_complete:
            scheduled_wait_complete = True
            print(
                f"  Job is scheduled; waiting {SHOW_SCHEDULED_POLL_DELAY} "
                "seconds before the next status check..."
            )
            wait_for_next_poll(
                job_status,
                status_since,
                deadline,
                interval=SHOW_SCHEDULED_POLL_DELAY,
            )
            continue

        wait_for_next_poll(
            job_status,
            status_since,
            deadline,
            interval=SHOW_POLL_INTERVAL,
        )

    render_status(last_status or "unknown", status_since, finish=True)
    print(f"Timed out after {POLL_TIMEOUT}s waiting for job to complete.")
    sys.exit(1)


def print_results(body):
    job_status = body.get("status")
    show_id    = body.get("showId")
    results    = body.get("results", {})

    print(f"\n{'='*60}")
    print(f"showId : {show_id}")
    print(f"status : {job_status}")
    if results.get("startedAt"):
        print(f"started: {results['startedAt']}")
    if results.get("updatedAt"):
        print(f"updated: {results['updatedAt']}")

    for group in results.get("byCommandType", []):
        print(f"\n{'─'*60}")
        print(f"type     : {group.get('type')}")
        print(f"commands : {group.get('commands')}")
        print(f"status   : {group.get('status')}")

        exec_errors = [e for e in group.get("execErrors", []) if e]
        if exec_errors:
            print(f"errors   : {exec_errors}")

        s3_url = group.get("s3Url")
        s3_expired = group.get("s3UrlExpiredAt")
        if s3_url:
            print(f"s3Url expires: {s3_expired}")
            print(f"\n--- Output ---")
            print(fetch_s3_output(s3_url))
        else:
            print("(no output URL)")

    print(f"{'='*60}\n")


def run_action_batches(
    organization_id,
    serials,
    commands,
    api_key,
    *,
    batch_size,
    confirmed,
    synchronous,
):
    """Run Show CLI command groups through safe, sequential action batches."""
    batch_ids = []
    failures = 0
    last_submitted = {}

    effective_batch_size = min(batch_size, MAX_SYNCHRONOUS_ACTIONS) if synchronous else batch_size
    serial_chunks = list(chunked(serials, effective_batch_size))
    command_groups = list(chunked(commands, MAX_COMMANDS_PER_SHOW))
    total_batches = len(serial_chunks) * len(command_groups)
    batch_number = 0

    for group_index, command_group in enumerate(command_groups, 1):
        group_jobs = []
        if len(command_groups) > 1:
            print(
                f"\nCommand group {group_index} of {len(command_groups)} "
                f"({len(command_group)} command(s)): {command_group}"
            )

        for serial_chunk in serial_chunks:
            batch_number += 1
            if total_batches > 1:
                print(f"\nAction batch {batch_number} of {total_batches}")

            if confirmed:
                # A device rejects a new request while a previous workflow is
                # active and also enforces one request every 60 seconds. Each
                # command group therefore runs in a separate action batch.
                wait_for_show_request_window(serial_chunk, last_submitted)

            created = enqueue_action_batch(
                organization_id,
                serial_chunk,
                command_group,
                api_key,
                confirmed=confirmed,
                synchronous=synchronous,
            )
            submitted_at = time.monotonic()
            if confirmed:
                for serial in serial_chunk:
                    last_submitted[serial] = submitted_at

            batch_id = str(created["id"])
            batch_ids.append(batch_id)

            if not confirmed:
                continue

            created_status = created.get("status", {})
            if created_status.get("completed") or created_status.get("failed"):
                completed = created
            else:
                completed = poll_action_batch(organization_id, batch_id, api_key)

            errors = report_action_batch_errors(completed)
            jobs = extract_show_jobs(completed)
            print(f"  Created {len(jobs)} Show CLI job(s) from action batch {batch_id}.")
            group_jobs.extend(jobs)
            if errors and not jobs:
                failures += len(serial_chunk)

        if not confirmed:
            continue

        if not group_jobs:
            print(
                "No Show CLI job IDs were returned for this command group. "
                "Review the action batch errors above."
            )
            continue

        # Poll every device workflow to completion before submitting the next
        # five-command group for those same devices.
        print(f"\nPolling {len(group_jobs)} Show CLI job(s)...")
        for index, (serial, show_id) in enumerate(group_jobs, 1):
            print(f"\nDevice {index}/{len(group_jobs)}: {serial}  showId: {show_id}")
            try:
                body = poll_job(serial, show_id, api_key)
            except SystemExit:
                failures += 1
                continue
            print_results(body)
            if body.get("status") != "complete":
                failures += 1

    if not confirmed:
        print("\nPreview complete. Unconfirmed action batch IDs:")
        for batch_id in batch_ids:
            print(f"  {batch_id}")
        return

    if failures:
        print(f"Completed with {failures} failed or timed-out device job(s).")
        sys.exit(1)


def main():
    global BASE_URL, DEBUG
    for index, argument in enumerate(sys.argv[1:]):
        next_argument = (
            sys.argv[index + 2]
            if index + 2 < len(sys.argv)
            else None
        )
        api_key_has_value = (
            argument.startswith("--api-key=")
            or (
                argument == "--api-key"
                and next_argument is not None
                and not next_argument.startswith("-")
            )
        )
        if api_key_has_value:
            print(
                "Error: API-key values are not accepted on the command line. "
                "Use --api-key with no value to enter it securely, or set "
                "MERAKI_API_KEY."
            )
            sys.exit(2)

    parser = argparse.ArgumentParser(description="Meraki Show CLI API client")
    targets = parser.add_mutually_exclusive_group()
    targets.add_argument("--serial",                       help="Single device serial (e.g. Q234-ABCD-5678)")
    targets.add_argument("--serials",        nargs="+",    help="Device serials for action-batch mode")
    targets.add_argument("--serial-file",                  help="File containing serials separated by lines, commas, or spaces")
    parser.add_argument("--commands",        nargs="+",
                                             help="Show commands to run; more than 5 are automatically split into action batches")
    parser.add_argument("--id",                             help="Poll an existing showId instead of creating a new job")
    parser.add_argument("--action-batch",    action="store_true",
                                             help="Submit Show CLI requests through organization action batches")
    parser.add_argument("--organization-id",               help="Organization ID required for action batches")
    parser.add_argument("--batch-id",                       help="Resume and poll an existing action batch")
    parser.add_argument("--batch-size",      type=int, default=DEFAULT_ACTION_BATCH_SIZE,
                                             help=f"Actions per batch (default: {DEFAULT_ACTION_BATCH_SIZE}, max: {MAX_ACTIONS_PER_BATCH})")
    parser.add_argument("--synchronous",     action="store_true",
                                             help=f"Create synchronous batches (automatically limited to {MAX_SYNCHRONOUS_ACTIONS} actions each)")
    parser.add_argument("--preview",         action="store_true",
                                             help="Create unconfirmed action batches and do not execute them")
    parser.add_argument(
        "--api-key",
        "--prompt-api-key",
        dest="prompt_api_key",
        action="store_true",
        help=(
            "Read the Meraki API key securely without echoing it; "
            "--api-key is an alias and does not accept a value"
        ),
    )
    parser.add_argument("--base-url",                       help=f"Override base URL (default: {BASE_URL})")
    parser.add_argument("--provision",       action="store_true",
                                             help="Provision device before running show (auto-triggered on trustpoint errors)")
    parser.add_argument("--provision-only",  action="store_true",
                                             help="Provision device and exit without running a show command")
    parser.add_argument("--debug",           action="store_true", help="Print request/response details for debugging")
    args = parser.parse_args()

    DEBUG = args.debug

    api_key = os.environ.get("MERAKI_API_KEY")
    if args.prompt_api_key:
        api_key = getpass.getpass("Meraki API key: ")
    if not api_key:
        print(
            "Error: use --prompt-api-key or set the MERAKI_API_KEY "
            "environment variable."
        )
        sys.exit(1)

    if args.base_url:
        BASE_URL = args.base_url.rstrip("/")

    if not 1 <= args.batch_size <= MAX_ACTIONS_PER_BATCH:
        print(f"Error: --batch-size must be between 1 and {MAX_ACTIONS_PER_BATCH}.")
        sys.exit(1)

    serials = []
    if args.serial:
        serials = [args.serial]
    elif args.serials:
        serials = args.serials
    elif args.serial_file:
        serials = read_serial_file(args.serial_file)
    serials = unique_serials(serials)

    auto_command_batch = bool(
        args.commands
        and len(args.commands) > MAX_COMMANDS_PER_SHOW
        and not args.action_batch
        and not args.batch_id
        and not args.id
    )
    if auto_command_batch:
        args.action_batch = True
        print(
            f"More than {MAX_COMMANDS_PER_SHOW} commands requested; "
            "automatically enabling action-batch mode."
        )

    batch_mode = args.action_batch or bool(args.batch_id)

    if args.preview and not args.action_batch:
        print("Error: --preview requires --action-batch.")
        sys.exit(1)
    if args.synchronous and not args.action_batch:
        print("Error: --synchronous requires --action-batch.")
        sys.exit(1)
    if batch_mode and not args.organization_id:
        print("Error: --organization-id is required for action-batch mode.")
        sys.exit(1)
    if args.batch_id and args.action_batch:
        print("Error: use either --batch-id or --action-batch, not both.")
        sys.exit(1)
    if args.batch_id and (serials or args.commands or args.id or args.provision or args.provision_only):
        print("Error: --batch-id cannot be combined with serial, command, job ID, or provisioning options.")
        sys.exit(1)

    if args.batch_id:
        completed = poll_action_batch(args.organization_id, args.batch_id, api_key)
        report_action_batch_errors(completed)
        jobs = extract_show_jobs(completed)
        if not jobs:
            print("No Show CLI jobs were found in this action batch.")
            return
        failures = 0
        for index, (serial, show_id) in enumerate(jobs, 1):
            print(f"\nDevice {index}/{len(jobs)}: {serial}  showId: {show_id}")
            try:
                body = poll_job(serial, show_id, api_key)
            except SystemExit:
                failures += 1
                continue
            print_results(body)
            if body.get("status") != "complete":
                failures += 1
        if failures:
            sys.exit(1)
        return

    if not serials:
        print("Error: provide --serial, --serials, or --serial-file.")
        sys.exit(1)

    if args.provision_only:
        for serial in serials:
            ensure_provisioned(serial, api_key)
        return

    if args.provision:
        for serial in serials:
            ensure_provisioned(serial, api_key)

    if args.action_batch:
        if args.id:
            print("Error: --id cannot be used with --action-batch.")
            sys.exit(1)
        if not args.commands:
            print("Error: --commands is required with --action-batch.")
            sys.exit(1)
        run_action_batches(
            args.organization_id,
            serials,
            args.commands,
            api_key,
            batch_size=args.batch_size,
            confirmed=not args.preview,
            synchronous=args.synchronous,
        )
        return

    if len(serials) != 1:
        print("Error: multiple serials require --action-batch.")
        sys.exit(1)

    serial = serials[0]

    if args.id:
        show_id = args.id
    elif args.commands:
        show_id = enqueue_job(serial, args.commands, api_key)
    else:
        print("Error: provide --commands to create a job or --id to poll an existing one.")
        sys.exit(1)

    body = poll_job(serial, show_id, api_key)
    print_results(body)


if __name__ == "__main__":
    main()
