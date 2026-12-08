# Security Log Detection and Incident Investigation Lab

## Project goal

Analyze simulated login events to identify repeated failed logins
that may need investigation.

## Files

- login_events.csv: Simulated login events.
- detect_logins.py: Python script that analyzes the events.
- incident_report.txt: Investigation report.

## Detection rule

The script flags five or more failed logins for the same username
and source IP within 10 minutes.

It also checks whether the same account and IP logged in successfully
within 10 minutes after the alert was triggered.

## Example result

The sample data contains five failed logins for the account "alex",
followed by a successful login. The rule is expected to flag this
activity for investigation.

## How to run

Open a terminal in the project folder and run:

python detect_logins.py

## Limitations

The logs are simulated. This is a Python-based lab, not a live SIEM.
The rule may miss slower attempts or attempts spread across
multiple IP addresses. It can also generate multiple alerts for
a continuing sequence of failures.