\# NetScanner: System \& Network Recon Tool



A modular, lightweight CLI tool written in Python designed to perform network discovery and security reconnaissance. The application combines Network-layer availability verification (ICMP) with Transport-layer service auditing (TCP port mapping and banner grabbing).



\---



\## ⚙️ Core Architecture \& Flow



This tool avoids bulky framework dependencies, utilizing native system-level socket bindings and low-level subprocess structures to analyze network states.



```mermaid

graph TD

&#x20;   A\[User Input: IP or Domain] --> B\[DNS Resolution]

&#x20;   B --> C{Phase 1: ICMP Ping Sweep}

&#x20;   C -->|Host Alive| D\[Phase 2: Targeted TCP Port Scan]

&#x20;   C -->|No Response| D

&#x20;   D --> E{Port Status Connection}

&#x20;   E -->|Open| F\[Socket Banner Grabbing]

&#x20;   E -->|Closed/Filtered| G\[Skip]

&#x20;   F --> H\[Compile Live Console Security Report]

&#x20;   G --> H

