# Log Anomaly Scanner

A lightweight Python project that scans web or authentication logs for simple
security indicators such as repeated failures, suspicious paths, and common
attack patterns.

## Features

- flags repeated failed login attempts
- detects requests that include suspicious files or traversal indicators
- produces a summary report in JSON
- uses plain Python so the logic is easy to review and explain

## Why it fits cybersecurity

Security analysts often review logs for attack indicators. This project shows
basic detection logic, pattern recognition, and structured reporting.

## Usage

```bash
python scanner.py sample.log
python scanner.py sample.log --output findings.json
```
