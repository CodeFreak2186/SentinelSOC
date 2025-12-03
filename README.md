# 🛡️ SentinelSOC
Real-Time Network Attack Detection & Automated Firewall Response (C++)

SentinelSOC is a real-time, behavior-based network security monitoring system built in C++. It detects DDoS attacks, Layer-7 WAF abuse, and distributed botnet traffic, dynamically scores trust per IP, auto-blacklists malicious sources, and generates real OS-level firewall rules for Windows and Linux.

It includes a live SOC dashboard, configuration-driven behavior, simulation & real log analysis modes, and an extensible architecture ready for ML integration.

---

## 🚀 Key Features

### ✅ Core Security Capabilities
- DDoS Detection (Layer 3/4)
- WAF Protection (Layer 7: /login, /api, /admin)
- Botnet Detection (Multi-IP Coordinated Attacks)
- Behavior-Based Trust Scoring per IP
- Auto Blacklisting with Timed Recovery

### ✅ Infrastructure-Level Defense
- Automatic Firewall Rule Generation:
    - Windows: netsh advfirewall
    - Linux: iptables
- Rules are saved to:
  firewall_rules.txt

### ✅ Monitoring & Operations
- Live SOC Dashboard
- Real-time attack visualization
- Press Q to safely exit
- Structured attack alerts

### ✅ Data & Config
- External Config Support (config.txt)
- Simulation Mode
- Real Log Analysis Mode (Apache / Nginx style)

---

## 🧠 Security Architecture

Traffic Input  
↓  
Rate & Endpoint Analysis  
↓  
Trust Score Engine  
↓  
DDoS / WAF / Botnet Detection  
↓  
Auto Blacklist  
↓  
Firewall Rule Generation  
↓  
Live SOC Dashboard

---

## 📂 Project Structure

ddos_detector/  
│  
├── src/  
│   ├── main.cpp  
│   ├── DdosDetector.cpp  
│   └── DdosDetector.h  
│  
├── config.txt  
├── firewall_rules.txt  
├── CMakeLists.txt  
└── cmake-build-debug/  
└── ddos_detector.exe

---

## ⚙️ Configuration (config.txt)

MAX_REQUESTS_PER_WINDOW=100  
WINDOW_SECONDS=1  
BLACKLIST_MINUTES=5  
BOTNET_THRESHOLD=20

---

## ▶️ How to Run

### 1. Build (CMake)
cmake -S . -B build  
cmake --build build

### 2. Run Program
./ddos_detector.exe

### 3. Choose Mode
1. Simulation
2. Real Log

---

## 🧪 Example Output

=== 🚨 AI AUTO-BLOCK ACTIVATED 🚨 ===  
IP: 99.88.77.66

🔥 FIREWALL RULES GENERATED FOR 99.88.77.66 🔥  
Windows:  
netsh advfirewall firewall add rule name="DDOS_BLOCK_99.88.77.66" dir=in action=block remoteip=99.88.77.66

Linux:  
iptables -A INPUT -s 99.88.77.66 -j DROP

---

## 🎯 Use Cases

- SOC Monitoring Simulation
- Cybersecurity Academic Projects
- DDoS & WAF Research
- Firewall Automation Testing
- Network Forensics Training
- ML-Based Intrusion Detection Research (Future)

---

## 🧩 Technology Stack

Language: C++17 / C++20  
Build System: CMake  
Platform: Windows & Linux

Concepts:
- IDS / IPS
- WAF
- Botnet Detection
- Firewall Automation

---

## 🛣️ Roadmap

### ✅ Completed
- DDoS Detection
- WAF Protection
- Botnet Detection
- Trust Scoring System
- Firewall Rule Generation
- Dashboard
- Config System
- Real Log Mode

### 🔜 Planned
- Full Modular Architecture
- ML-Based Attack Classification
- GEO-IP Risk Scoring
- SIEM-Ready Structured Logging
- Web-Based SOC Dashboard

---

## 🧑‍💻 Author

Sanskaar Undale  
Cybersecurity | C++ Systems | Full-Stack | ML-Security Research

---

## 📜 License

MIT License — free to use, modify, and distribute.

---
