# Meraki Show Command API Script

A secure, dependency-free Python client for running IOS XE `show` commands on
Meraki-managed switches through the Meraki Dashboard Show CLI Live Tools API.

The script supports direct requests and organization action batches, including
multi-device jobs, automatic command grouping, provisioning checks, asynchronous
status polling, and retrieval of command output.

## Features

- Run up to five show commands in a single Show CLI request.
- Automatically divide larger command sets into action batches.
- Submit requests to one device or multiple devices.
- Use synchronous or asynchronous organization action batches.
- Resume polling an existing Show CLI job or action batch.
- Provision the device trustpoint when required.
- Respect the per-device Show CLI request interval.
- Poll every five seconds until a job is scheduled, wait 30 seconds once, and
  then resume five-second polling.
- Prompt for API keys without displaying or placing them in command history.
- Redact API keys, credentials, tokens, cookies, and signed URLs from debug
  output and errors.

## Requirements

- Python 3.9 or later
- A Meraki Dashboard API key with access to the target organization and device
- A Meraki-managed switch that supports the Show CLI Live Tools API

The script uses only the Python standard library.

## Secure authentication

The recommended method is the hidden prompt:

```bash
python3 show_cli.py --api-key \
  --serial Q234-ABCD-5678 \
  --commands "show version" "show clock"
```

The `--api-key` flag intentionally does not accept a value. The script prompts
for the key without echoing it.

Alternatively, set `MERAKI_API_KEY` in the environment using your preferred
secret-management workflow. Do not place API keys directly in commands,
scripts, source files, or `.env` files committed to Git.

## Examples

Run commands on one device:

```bash
python3 show_cli.py --api-key \
  --serial Q234-ABCD-5678 \
  --commands "show version" "show clock"
```

Submit an organization action batch:

```bash
python3 show_cli.py --api-key \
  --action-batch \
  --organization-id 123456 \
  --serial Q234-ABCD-5678 \
  --commands "show version" "show interfaces"
```

Run commands on multiple devices:

```bash
python3 show_cli.py --api-key \
  --action-batch \
  --organization-id 123456 \
  --serials Q234-ABCD-5678 Q234-ABCD-9012 \
  --commands "show version"
```

Use a file containing device serial numbers:

```bash
python3 show_cli.py --api-key \
  --action-batch \
  --organization-id 123456 \
  --serial-file serials.txt \
  --commands "show version"
```

Resume an existing action batch:

```bash
python3 show_cli.py --api-key \
  --organization-id 123456 \
  --batch-id 987654
```

Enable sanitized debug logging:

```bash
python3 show_cli.py --api-key --debug \
  --serial Q234-ABCD-5678 \
  --commands "show version"
```

Run `python3 show_cli.py --help` for all options.

## Security notes

- Treat Meraki API keys as secrets and rotate them immediately if exposed.
- Debug logging is sanitized, but command output itself is printed verbatim.
  Review device output before sharing it.
- Unconfirmed action batches can be created with `--preview`.
- Use an API key with the minimum permissions required for the intended
  organizations and devices.

## Disclaimer

This is an independent utility and is not an official Cisco Meraki SDK.
