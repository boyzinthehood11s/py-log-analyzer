import argparse
from collections import Counter
from datetime import datetime


VERSION = "1.0"


def banner():
    print("""
========================================
        Python Log Analyzer
            Version 1.0
========================================
""")


def get_arguments():
    parser = argparse.ArgumentParser(
        description="Python Log Analyzer for Security Detection"
    )
    parser.add_argument(
        "-f", "--file",
        dest="logfile",
        help="Path to log file",
        required=True
    )
    parser.add_argument(
        "-t", "--threshold",
        dest="threshold",
        help="Failed attempts threshold",
        type=int,
        default=3
    )
    return parser.parse_args()


def analyze_log(file_path):
    failed_ips = []

    with open(file_path, "r") as log:
        for line in log:
            if "Failed password" in line:
                ip = line.split()[-1]
                failed_ips.append(ip)

    return Counter(failed_ips)


if __name__ == "__main__":
    banner()

    args = get_arguments()
    logfile = args.logfile
    threshold = args.threshold
    date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    results = analyze_log(logfile)

    print("[ Suspicious Activity ]\n")
    for ip, count in results.items():
        if count >= threshold:
            print(f"{ip} -> {count} failed attempts [ALERT]")

    with open("output/report.txt", "w") as f:
        f.write("Python Log Analysis Report\n")
        f.write("==========================\n\n")
        f.write(f"Version: {VERSION}\n")
        f.write(f"Date: {date}\n")
        f.write(f"Log File: {logfile}\n")
        f.write(f"Threshold: {threshold}\n\n")

        f.write("[ Suspicious IPs ]\n")
        for ip, count in results.items():
            if count >= threshold:
                f.write(f"{ip} -> {count} failed attempts\n")

