#!/usr/bin/env python3
import socket
import subprocess
import sys
import platform
from datetime import datetime

class NetworkScanner:
    def __init__(self):
        self.banner = """
     _   _      _   ____                                      
    | \ | | ___| |_/ ___|  ___ __ _ _ __  _ __   ___ _ __ 
    |  \| |/ _ \ __\___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
    | |\  |  __/ |_ ___) | (_| (_| | | | | | | |  __/ |   
    |_| \_|\___|\__|____/ \___\__,_|_| |_|_| |_|\___|_|   
    =================== System & Network Recon Tool ===================
        """

    def print_banner(self):
        print(self.banner)

    def ping_host(self, host):
        """
        Performs an ICMP ping sweep to verify if a host is online.
        Adapts dynamically to Windows or Linux/macOS environments.
        """
        # Determine the OS platform to apply the correct ping flag
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        command = ['ping', param, '1', host]
        
        try:
            # Run the command silently
            output = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return output.returncode == 0
        except Exception:
            return False

    def scan_port(self, target_ip, port):
        """
        Attempts a TCP 3-way handshake connection to verify if a port is open.
        Includes banner grabbing if an application answers the connection.
        """
        try:
            # Set up a TCP socket with a tight 1-second timeout for speed
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.0)
            
            result = s.connect_ex((target_ip, port))
            
            if result == 0:
                # Port is open, attempt to grab service banner
                try:
                    s.send(b'Hello\r\n')
                    banner = s.recv(1024).decode().strip('\n\r ')
                    s.close()
                    return True, banner if banner else "Unknown Service (No Banner)"
                except Exception:
                    s.close()
                    return True, "Unknown Service"
            s.close()
            return False, None
        except Exception:
            return False, None

    def run(self):
        self.print_banner()
        
        # 1. Get Target Target
        target = input("[*] Enter Target IP or Domain (e.g., 192.168.1.1 or scanme.nmap.org): ").strip()
        if not target:
            print("[-] Error: Target cannot be empty.")
            sys.exit(1)
            
        try:
            target_ip = socket.gethostbyname(target)
        except socket.gaierror:
            print(f"[-] Error: Could not resolve hostname '{target}'.")
            sys.exit(1)

        print(f"\n[+] Target Resolved: {target} -> {target_ip}")
        print(f"[+] Scan initiated at: {str(datetime.now())}")
        print("-" * 60)

        # 2. Network Layer Check: Ping Sweep
        print("[*] Phase 1: Checking host availability via ICMP...")
        is_alive = self.ping_host(target_ip)
        if is_alive:
            print(f"[✓] Host {target_ip} is active and responding to pings.")
        else:
            print(f"[!] Host {target_ip} did not respond to ICMP. Proceeding with port scan anyway...")
        print("-" * 60)

        # 3. Transport Layer Check: Standard Common Ports Scan
        # A curated list of common enterprise and infrastructure service ports
        common_ports = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 
            53: "DNS", 80: "HTTP", 110: "POP3", 139: "NetBIOS",
            443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP"
        }

        print(f"[*] Phase 2: Scanning {len(common_ports)} common TCP ports...")
        print(f"{'PORT':<10}{'STATE':<10}{'SERVICE':<15}{'BANNER/INFO'}")
        print("." * 60)

        open_ports_count = 0
        for port, service_name in common_ports.items():
            is_open, banner = self.scan_port(target_ip, port)
            if is_open:
                open_ports_count += 1
                print(f"{port:<10}{'OPEN':<10}{service_name:<15}{banner}")

        print("-" * 60)
        print(f"[✓] Scan Completed. Found {open_ports_count} open ports.")

if __name__ == "__main__":
    try:
        scanner = NetworkScanner()
        scanner.run()
    except KeyboardInterrupt:
        print("\n[-] Scan aborted by user.")
        sys.exit(0)