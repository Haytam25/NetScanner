\# NetScanner: System \& Network Recon Tool



A modular, lightweight CLI tool written in Python designed to perform network discovery and security reconnaissance. The application combines Network-layer availability verification (ICMP) with Transport-layer service auditing (TCP port mapping and banner grabbing).



\---



\## ⚙️ Core Architecture \& Flow



This tool avoids bulky framework dependencies, utilizing native system-level socket bindings and low-level subprocess structures to analyze network states.


```mermaid
graph TD
    A[User Input: IP or Domain] --> B[DNS Resolution]
    B --> C{Phase 1: ICMP Ping Sweep}
    C -->|Host Alive| D[Phase 2: Targeted TCP Port Scan]
    C -->|No Response| D
    D --> E{Port Status Connection}
    E -->|Open| F[Socket Banner Grabbing]
    E -->|Closed/Filtered| G[Skip]
    F --> H[Compile Live Console Security Report]
    G --> H
