import csv
from collections import defaultdict
from datetime import datetime, timedelta

FAILURE_LIMIT = 5
TIME_WINDOW = timedelta(minutes=10)
events = []

# Read each row from the CSV file.
with open("login_events.csv", newline="", encoding="utf-8-sig") as file:
    for row in csv.DictReader(file):
        row["time"] = datetime.strptime(
            row["timestamp"], "%Y-%m-%d %H:%M:%S"
        )
        events.append(row)

# Process the events in the order they happened.
events.sort(key=lambda event: event["time"])
failures = defaultdict(list)
alerts = []

for event in events:
    key = (event["username"], event["source_ip"])
    current_time = event["time"]

    if event["status"] == "FAILURE":
        failures[key].append(current_time)
        failures[key] = [
            time for time in failures[key]
            if current_time - time <= TIME_WINDOW
        ]

        if len(failures[key]) >= FAILURE_LIMIT:
            alerts.append({
                "username": event["username"],
                "source_ip": event["source_ip"],
                "first_failure": failures[key][0],
                "last_failure": current_time,
                "count": len(failures[key]),
                "success": None
            })

    elif event["status"] == "SUCCESS":
        for alert in alerts:
            same_login = (
                alert["username"] == event["username"]
                and alert["source_ip"] == event["source_ip"]
            )
            soon_after = (
                current_time - alert["last_failure"] <= TIME_WINDOW
            )
            if same_login and soon_after and alert["success"] is None:
                alert["success"] = current_time

if not alerts:
    print("No alerts found.")

for alert in alerts:
    print("\n--- SUSPICIOUS LOGIN ALERT ---")
    print("Username:", alert["username"])
    print("Source IP:", alert["source_ip"])
    print("Failures in 10 minutes:", alert["count"])
    print("First failure:", alert["first_failure"])
    print("Last failure:", alert["last_failure"])

    if alert["success"]:
        print("Success after alert:", alert["success"])
    else:
        print("Success after alert: None found within 10 minutes")