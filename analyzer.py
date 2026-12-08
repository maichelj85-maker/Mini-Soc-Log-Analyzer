import pandas as pd

def load_logs():
    data = pd.read_csv("data/login_logs.csv")
    return data


def analyze_logs(data):
    failed_attempts = data[data["status"] == "Failed"]

    failed_by_ip = failed_attempts.groupby("ip_address").size()

    suspicious_ips = failed_by_ip[failed_by_ip >= 3]

    return failed_attempts, suspicious_ips


def main():
    logs = load_logs()

    failed_attempts, suspicious_ips = analyze_logs(logs)

    print("===== MINI SOC LOG ANALYZER =====")

    print("\nTotal Login Attempts:")
    print(len(logs))

    print("\nFailed Login Attempts:")
    print(len(failed_attempts))

    print("\nSuspicious IP Addresses:")

    if suspicious_ips.empty:
        print("No suspicious IPs detected")
    else:
        print(suspicious_ips)


if __name__ == "__main__":
    main()