from collections import defaultdict

log_file = "network_logs.txt"
alert_file = "alerts.txt"

# Threshold for port scanning detection
PORT_SCAN_THRESHOLD = 5

def detect_port_scanning():
    ip_ports = defaultdict(set)

    with open(log_file, "r") as file:
        for line in file:
            if "->" in line:
                parts = line.strip().split(" -> ")
                ip = parts[0]
                port = parts[1]

                ip_ports[ip].add(port)

    alerts = []

    for ip, ports in ip_ports.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            alerts.append(f"[ALERT] Port scanning detected from {ip} on ports {list(ports)}")

    return alerts


def save_alerts(alerts):
    with open(alert_file, "w") as file:
        for alert in alerts:
            file.write(alert + "\n")


if __name__ == "__main__":
    alerts = detect_port_scanning()
    save_alerts(alerts)

    print("Detection complete. Alerts:")
    for alert in alerts:
        print(alert)