# Cyber Log Sentinel

Small, dependency-free SOC helper that detects brute-force patterns and successful logins after repeated failures in JSONL authentication logs.

## Run

~~~powershell
python -m unittest discover -s .
python sentinel.py auth.jsonl --threshold 3
~~~

The tool is offline by design. It parses only the file supplied by the operator and emits JSON findings suitable for a first triage pass.

## Input

Each line is a JSON object with timestamp, username, source_ip, event, and optional success fields. Timestamps are ISO-8601 and event is usually login.

## Safety

This is a defensive parser, not an intrusion tool. It does not connect to hosts, attempt authentication, or block accounts.

## License

MIT
