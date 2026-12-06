
import os
import pandas as pd
import matplotlib.pyplot as plt


# ==========================================================
# 1. CONFIGURATION
# ==========================================================

LOG_FILE = "logs/sample_auth.log"
ALERT_FILE = "logs/security_alerts.log"
SUMMARY_FILE = "logs/security_summary.txt"
IP_REPORT_FILE = "logs/suspicious_ip_report.csv"

COLUMNS = ["timestamp", "ip_address", "username", "status"]

# Detection thresholds
USER_THRESHOLD = 3
IP_THRESHOLD = 3
MIN_FAILED_ATTEMPTS = 3
TIME_THRESHOLD = 10
IP_COUNT_THRESHOLD = 2
IP_ACTIVITY_THRESHOLD = 3
FAILURE_RATE_THRESHOLD = 80


# ==========================================================
# 2. LOAD LOG DATA
# ==========================================================

os.makedirs("logs", exist_ok=True)

logs = pd.read_csv(LOG_FILE, names=COLUMNS)

logs["timestamp"] = pd.to_datetime(logs["timestamp"])
logs["status"] = logs["status"].str.strip().str.upper()

print("\n[INFO] Security logs loaded successfully.")

# Separate failed login attempts
failed_logins = logs[logs["status"] == "FAILED"].copy()


# ==========================================================
# 3. ANALYZE FAILED LOGIN ATTEMPTS
# ==========================================================

# Count failed attempts by username
failed_counts = failed_logins["username"].value_counts()

suspicious_users = failed_counts[
    failed_counts >= USER_THRESHOLD
]

print("\nPotentially Suspicious Users:")
print(suspicious_users)


# Count failed attempts by IP address
failed_ips = failed_logins["ip_address"].value_counts()

suspicious_ips = failed_ips[
    failed_ips >= IP_THRESHOLD
]

print("\nPotentially Suspicious IP Addresses:")
print(suspicious_ips)


# ==========================================================
# 4. DETECT SUSPICIOUS LOGIN ACTIVITY
# ==========================================================

suspicious_activity = failed_logins[
    failed_logins["username"].isin(suspicious_users.index)
    & failed_logins["ip_address"].isin(suspicious_ips.index)
].copy()

# Sort login attempts before calculating time differences
suspicious_activity = suspicious_activity.sort_values(
    ["username", "ip_address", "timestamp"]
)

print("\nSuspicious Login Activity:")
print(suspicious_activity)


# ==========================================================
# 5. DETECT RAPID LOGIN ATTEMPTS
# ==========================================================

# Calculate time between failed attempts for each username/IP pair
suspicious_activity["time_difference"] = (
    suspicious_activity.groupby(
        ["username", "ip_address"]
    )["timestamp"].diff().dt.total_seconds()
)

print("\nTime Between Failed Attempts:")
print(
    suspicious_activity[
        ["username", "ip_address", "timestamp", "time_difference"]
    ]
)

# Find attempts within the configured time threshold
rapid_attempts = suspicious_activity[
    suspicious_activity["time_difference"] <= TIME_THRESHOLD
]

print("\nRapid Login Attempts:")
print(rapid_attempts)


# ==========================================================
# 6. BRUTE-FORCE DETECTION
# ==========================================================

brute_force_alerts = []

for (username, ip_address), group in suspicious_activity.groupby(
    ["username", "ip_address"]
):

    rapid_count = (
        group["time_difference"] <= TIME_THRESHOLD
    ).sum()

    if (
        len(group) >= MIN_FAILED_ATTEMPTS
        and rapid_count >= MIN_FAILED_ATTEMPTS - 1
    ):

        alert = {
            "username": username,
            "ip_address": ip_address,
            "failed_attempts": len(group),
            "rapid_attempts": rapid_count,
            "first_attempt": group["timestamp"].min(),
            "last_attempt": group["timestamp"].max()
        }

        brute_force_alerts.append(alert)

        print("\n" + "=" * 50)
        print("[HIGH ALERT] Possible Brute-Force Attack!")
        print("=" * 50)

        print(f"Username: {username}")
        print(f"IP Address: {ip_address}")
        print(f"Failed Attempts: {len(group)}")
        print(f"Rapid Attempts: {rapid_count}")
        print(f"First Attempt: {alert['first_attempt']}")
        print(f"Last Attempt: {alert['last_attempt']}")


# ==========================================================
# 7. SAVE BRUTE-FORCE ALERTS
# ==========================================================

if brute_force_alerts:

    with open(ALERT_FILE, "a", encoding="utf-8") as alert_file:

        for alert in brute_force_alerts:

            alert_file.write(
                f"\n{'=' * 50}\n"
                f"ALERT: Possible Brute-Force Attack\n"
                f"Username: {alert['username']}\n"
                f"IP Address: {alert['ip_address']}\n"
                f"Failed Attempts: {alert['failed_attempts']}\n"
                f"Rapid Attempts: {alert['rapid_attempts']}\n"
                f"First Attempt: {alert['first_attempt']}\n"
                f"Last Attempt: {alert['last_attempt']}\n"
                f"{'=' * 50}\n"
            )

    print("\n[INFO] Brute-force alerts saved successfully.")

else:
    print("\n[INFO] No strong brute-force pattern detected.")


# ==========================================================
# 8. GROUP FAILED ATTEMPTS BY USERNAME AND IP
# ==========================================================

grouped_attempts = failed_logins.groupby(
    ["username", "ip_address"]
).size()

print("\nFailed Attempts by Username and IP:")
print(grouped_attempts)

suspicious_groups = grouped_attempts[
    grouped_attempts >= MIN_FAILED_ATTEMPTS
]

print("\nSuspicious Login Groups:")
print(suspicious_groups)


# ==========================================================
# 9. DETECT MULTIPLE IP ADDRESSES TARGETING ONE ACCOUNT
# ==========================================================

ip_counts_per_user = (
    failed_logins.groupby("username")["ip_address"].nunique()
)

multiple_ip_users = ip_counts_per_user[
    ip_counts_per_user >= IP_COUNT_THRESHOLD
]

print("\nAccounts Targeted by Multiple IPs:")
print(multiple_ip_users)


# Save multiple-IP alerts
if not multiple_ip_users.empty:

    with open(ALERT_FILE, "a", encoding="utf-8") as alert_file:

        for username, ip_count in multiple_ip_users.items():

            user_ips = failed_logins[
                failed_logins["username"] == username
            ]["ip_address"].unique()

            alert_file.write(
                f"\n[HIGH ALERT] Multiple IP Addresses Detected!\n"
                f"Username: {username}\n"
                f"Unique IP Addresses: {ip_count}\n"
                f"IP Addresses: {', '.join(user_ips)}\n"
            )

    print("\n[INFO] Multiple-IP alerts saved successfully.")

else:
    print("\n[INFO] No accounts targeted by multiple IPs.")


# ==========================================================
# 10. LOGIN STATISTICS
# ==========================================================

login_summary = logs["status"].value_counts()

total_attempts = len(logs)
failed_attempts = (logs["status"] == "FAILED").sum()
successful_attempts = (logs["status"] == "SUCCESS").sum()

failure_percentage = (
    (failed_attempts / total_attempts) * 100
    if total_attempts > 0 else 0
)

print("\nLogin Status Summary:")
print(login_summary)

print(f"\nTotal Login Attempts: {total_attempts}")
print(f"Successful Logins: {successful_attempts}")
print(f"Failed Login Attempts: {failed_attempts}")
print(f"Login Failure Rate: {failure_percentage:.2f}%")


# ==========================================================
# 11. IP ADDRESS ACTIVITY
# ==========================================================

ip_activity = logs["ip_address"].value_counts()

print("\nLogin Attempts by IP Address:")
print(ip_activity)

high_activity_ips = ip_activity[
    ip_activity >= IP_ACTIVITY_THRESHOLD
]

print("\nHigh-Activity IP Addresses:")
print(high_activity_ips)


# ==========================================================
# 12. SECURITY SEVERITY LEVELS
# ==========================================================

def get_severity(failed_attempts):

    if failed_attempts >= 5:
        return "HIGH"

    elif failed_attempts >= 3:
        return "MEDIUM"

    return "LOW"


# ==========================================================
# 13. IP LOGIN FAILURE RATES
# ==========================================================

ip_login_stats = (
    logs.groupby("ip_address")["status"]
    .value_counts()
    .unstack(fill_value=0)
    .reindex(columns=["FAILED", "SUCCESS"], fill_value=0)
)

# Calculate failure percentage per IP
total_ip_attempts = (
    ip_login_stats["FAILED"] + ip_login_stats["SUCCESS"]
)

ip_login_stats["failure_rate"] = (
    ip_login_stats["FAILED"]
    .div(total_ip_attempts.where(total_ip_attempts != 0))
    .fillna(0) * 100
)

print("\nLogin Statistics by IP:")
print(ip_login_stats)


# Identify suspicious IP addresses
suspicious_failure_rates = ip_login_stats[
    (ip_login_stats["FAILED"] >= MIN_FAILED_ATTEMPTS)
    & (ip_login_stats["failure_rate"] >= FAILURE_RATE_THRESHOLD)
].copy()

# Assign severity levels
suspicious_failure_rates["severity"] = (
    suspicious_failure_rates["FAILED"].apply(get_severity)
)

print("\nSuspicious IP Addresses:")
print(suspicious_failure_rates)


# Export suspicious IP report
suspicious_failure_rates.to_csv(IP_REPORT_FILE)

print("\n[INFO] Suspicious IP report generated.")


# ==========================================================
# 14. GENERATE SECURITY SUMMARY REPORT
# ==========================================================

with open(SUMMARY_FILE, "w", encoding="utf-8") as report:

    report.write("SECURITY LOG ANALYSIS SUMMARY\n")
    report.write("=" * 40 + "\n\n")

    # Login statistics
    report.write("LOGIN STATISTICS\n")
    report.write("-" * 40 + "\n")

    report.write(f"Total Login Attempts: {total_attempts}\n")
    report.write(f"Successful Logins: {successful_attempts}\n")
    report.write(f"Failed Logins: {failed_attempts}\n")
    report.write(f"Login Failure Rate: {failure_percentage:.2f}%\n\n")

    # Brute-force detection
    report.write("BRUTE-FORCE DETECTION\n")
    report.write("-" * 40 + "\n")

    if brute_force_alerts:

        for alert in brute_force_alerts:

            report.write(
                f"Severity: HIGH\n"
                f"Username: {alert['username']}\n"
                f"IP Address: {alert['ip_address']}\n"
                f"Failed Attempts: {alert['failed_attempts']}\n"
                f"Rapid Attempts: {alert['rapid_attempts']}\n"
                f"First Attempt: {alert['first_attempt']}\n"
                f"Last Attempt: {alert['last_attempt']}\n\n"
            )

    else:
        report.write("No brute-force activity detected.\n\n")

    # Multiple IP detection
    report.write("ACCOUNTS TARGETED BY MULTIPLE IPs\n")
    report.write("-" * 40 + "\n")

    if not multiple_ip_users.empty:

        for username, count in multiple_ip_users.items():

            report.write(
                f"Username: {username}\n"
                f"Unique IP Addresses: {count}\n\n"
            )

    else:
        report.write("No accounts targeted by multiple IPs.\n\n")

    # Suspicious IP addresses
    report.write("SUSPICIOUS IP ADDRESSES\n")
    report.write("-" * 40 + "\n")

    if not suspicious_failure_rates.empty:

        for ip, row in suspicious_failure_rates.iterrows():

            report.write(
                f"IP Address: {ip}\n"
                f"Failed Attempts: {row['FAILED']}\n"
                f"Failure Rate: {row['failure_rate']:.2f}%\n"
                f"Severity: {row['severity']}\n\n"
            )

    else:
        report.write("No suspicious IP addresses detected.\n")

print("\n[INFO] Security summary report generated.")


# ==========================================================
# 15. DATA VISUALIZATIONS
# ==========================================================

# Chart 1: Successful vs Failed Logins
login_counts = logs["status"].value_counts()

plt.figure(figsize=(8, 5))

login_counts.plot(
    kind="bar",
    title="Successful vs Failed Login Attempts",
    xlabel="Login Status",
    ylabel="Number of Attempts"
)

plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig("logs/login_summary.png")


# Chart 2: Login Attempts by IP Address
ip_counts = logs["ip_address"].value_counts()

plt.figure(figsize=(10, 5))

ip_counts.plot(
    kind="bar",
    title="Login Attempts by IP Address",
    xlabel="IP Address",
    ylabel="Number of Attempts"
)

plt.xticks(rotation=45)
plt.tight_layout()
plt.savefig("logs/login_attempts_by_ip.png")


# Chart 3: Failed Login Attempts by Username
failed_user_counts = failed_logins["username"].value_counts()

plt.figure(figsize=(8, 5))

failed_user_counts.plot(
    kind="bar",
    title="Failed Login Attempts by Username",
    xlabel="Username",
    ylabel="Failed Attempts"
)

plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig("logs/failed_logins_by_username.png")

print("\n[INFO] All visualizations saved successfully.")

# Display all three charts
plt.show()
