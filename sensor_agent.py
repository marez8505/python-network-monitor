import requests
import socket
import time
import json
import os
from scapy.all import ARP, Ether, srp

# --- Configuration ---
# !!! IMPORTANT: Replace with your actual Hub IP Address !!!
HUB_URL = "http://YOUR_HUB_IP_ADDRESS:8080/log"
LOCAL_NETWORK_CIDR = "192.168.1.0/24" # !!! IMPORTANT: Change if needed !!!
SCAN_INTERVAL_SECONDS = 60
STATE_FILE = "known_devices.json"

def get_local_hostname():
    """Gets the hostname of the machine running the script."""
    return socket.gethostname()

def load_known_devices():
    """Loads the list of known devices from the state file."""
    if not os.path.exists(STATE_FILE):
        print(f"[*] State file '{STATE_FILE}' not found. Will create a new one.")
        return {}
    try:
        with open(STATE_FILE, 'r') as f:
            known_devices = json.load(f)
            print(f"[+] Loaded {len(known_devices)} known devices from state file.")
            return known_devices
    except (json.JSONDecodeError, IOError) as e:
        print(f"[!] Error loading state file: {e}. Starting with an empty list.")
        return {}

def save_known_devices(devices):
    """Saves the current list of devices to the state file."""
    try:
        with open(STATE_FILE, 'w') as f:
            json.dump(devices, f, indent=4)
    except IOError as e:
        print(f"[!] Error saving state file: {e}")

def scan_network(network_cidr):
    """Performs an ARP scan and returns a dictionary of {ip: mac}."""
    print(f"[*] Scanning network: {network_cidr}...")
    try:
        arp_request = ARP(pdst=network_cidr)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        answered_list = srp(broadcast / arp_request, timeout=2, verbose=False)[0]

        devices = {element[1].psrc: element[1].hwsrc for element in answered_list}
        print(f"[+] Found {len(devices)} devices in this scan.")
        return devices
    except Exception as e:
        print(f"[!] Error during scan: {e}")
        return {}

def send_to_hub(data_type, alert_data):
    """Formats and sends a specific alert to the central hub server."""
    hostname = get_local_hostname()
    payload = {
        "sensor_id": hostname,
        "type": data_type,
        "data": alert_data
    }
    try:
        print(f"[*] Sending '{data_type}' alert to hub...")
        response = requests.post(HUB_URL, json=payload)
        response.raise_for_status()
        print(f"[+] Hub responded: {response.json().get('message')}")
    except requests.exceptions.RequestException as e:
        print(f"[!] Failed to send data to hub: {e}")

# --- Main Execution ---
if __name__ == '__main__':
    print(f"--- Stateful Sensor Agent starting on {get_local_hostname()} ---")

    # 1. Load the initial state
    known_devices_by_ip = load_known_devices()

    try:
        while True:
            # 2. Scan the network
            current_devices = scan_network(LOCAL_NETWORK_CIDR)

            if not current_devices:
                print("[*] No devices found in this cycle. Waiting...")
                time.sleep(SCAN_INTERVAL_SECONDS)
                continue

            # Invert the known devices dict for easy MAC lookup
            known_devices_by_mac = {v: k for k, v in known_devices_by_ip.items()}

            # 3. Compare current scan with known devices
            for ip, mac in current_devices.items():
                # Check for MAC address changes (potential spoofing)
                if ip in known_devices_by_ip and known_devices_by_ip[ip] != mac:
                    alert = {
                        "ip_address": ip,
                        "old_mac": known_devices_by_ip[ip],
                        "new_mac": mac,
                        "message": "Potential ARP spoofing detected!"
                    }
                    send_to_hub("mac_address_changed", alert)
                    # Update the known device to the new reality to avoid repeated alerts
                    known_devices_by_ip[ip] = mac

                # Check for new devices
                elif mac not in known_devices_by_mac:
                    alert = {
                        "ip_address": ip,
                        "mac_address": mac,
                        "message": "A new, unknown device has joined the network."
                    }
                    send_to_hub("new_device_detected", alert)
                    # Add the new device to our known list
                    known_devices_by_ip[ip] = mac

            # 4. Save the updated state for the next run
            if known_devices_by_ip: # only save if we have data
                save_known_devices(known_devices_by_ip)

            # 5. Send a periodic status update so we know the sensor is alive
            send_to_hub("status_update", {"device_count": len(current_devices)})

            print(f"[*] Cycle complete. Waiting for {SCAN_INTERVAL_SECONDS} seconds...")
            time.sleep(SCAN_INTERVAL_SECONDS)

    except KeyboardInterrupt:
        print("\n[!] Sensor agent stopped by user.")
