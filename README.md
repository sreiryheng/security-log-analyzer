# Python Security Log Analyzer

A Python-based cybersecurity project that analyzes authentication logs to identify suspicious login activity, detect possible brute-force attacks, and generate security reports and visualizations.

## Features

- **Login Analysis:** Tracks successful and failed login attempts.
- **Suspicious User Detection:** Identifies accounts with repeated failed login attempts.
- **Suspicious IP Detection:** Finds IP addresses associated with repeated login failures.
- **Brute-Force Detection:** Identifies rapid failed login attempts within a configurable time window.
- **Multiple IP Detection:** Detects accounts receiving failed login attempts from multiple IP addresses.
- **Security Severity Levels:** Assigns HIGH and MEDIUM severity levels to suspicious IP addresses.
- **Failure Rate Analysis:** Calculates login failure percentages for individual IP addresses.
- **Automated Reporting:** Exports security summaries as TXT files and suspicious IP reports as CSV files.
- **Data Visualization:** Creates charts to display login statistics and suspicious activity.

## Technologies Used

- Python
- Pandas
- Matplotlib

## Project Structure

```text
security-log-analyzer/
│
├── logs/
│   └── sample_auth.log
│
├── src/
│   └── log_analyzer.py
│
├── .gitignore
├── requirements.txt
└── README.md
```

Generated reports and charts are saved in the `logs/` directory when the analyzer runs.

## Installation

1. Clone the repository:

```bash
git clone https://github.com/sreiryheng/security-log-analyzer.git
```

2. Navigate to the project directory:

```bash
cd security-log-analyzer
```

3. Create a virtual environment:

```bash
python -m venv .venv
```

4. Activate the virtual environment.

Windows:

```powershell
.venv\Scripts\activate
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the analyzer from the project root:

```bash
python src/log_analyzer.py
```

The program reads sample authentication data from:

```text
logs/sample_auth.log
```

The input file contains comma-separated values in this order:

```text
timestamp,ip_address,username,status
```

Example:

```text
2026-12-05 08:20:45,192.0.2.10,administrator,FAILED
2026-12-05 08:20:50,192.0.2.10,administrator,FAILED
2026-12-05 08:20:55,192.0.2.10,administrator,FAILED
2026-12-05 08:21:00,192.0.2.10,administrator,FAILED
```

The analyzer uses configurable thresholds to identify suspicious patterns, such as repeated failed login attempts and rapid authentication attempts.

## Generated Reports

The analyzer generates the following files:

| File | Description |
|---|---|
| `security_alerts.log` | Records detected security alerts |
| `security_summary.txt` | Provides an overview of login activity and detected threats |
| `suspicious_ip_report.csv` | Contains suspicious IP addresses, failure rates, and severity levels |
| `login_summary.png` | Visualizes successful vs. failed logins |
| `login_attempts_by_ip.png` | Visualizes login attempts by IP address |
| `failed_logins_by_username.png` | Visualizes failed login attempts by username |

## Learning Objectives

This project helped me practice:

- Reading and processing structured log data with Pandas.
- Filtering and grouping authentication records.
- Using timestamps to identify rapid login attempts.
- Applying conditional logic to detect suspicious activity.
- Calculating login failure rates.
- Generating automated reports using Python.
- Creating data visualizations with Matplotlib.

## Disclaimer

This project is intended for educational purposes and uses sample authentication log data. The included IP addresses are reserved for documentation and example use. Detection rules are threshold-based and do not establish that an account or IP address is malicious. This project is not a production security monitoring system.