# 🛡️ SENTINEL SOC

### Windows Security Intelligence Platform

SENTINEL SOC is a Python-based Windows security monitoring dashboard built with Streamlit. It collects Windows event logs, normalizes event information, assigns severity levels, and displays security alerts through an interactive dashboard.

## 🚀 Features

- Windows event log collection
- System and Application log monitoring
- Event parsing and severity classification
- Basic severity-based alert generation
- Security alert tracking
- Interactive dashboard with Streamlit
- Event and alert visualizations using Plotly
- Dark SOC-inspired user interface

## 🏗️ Project Architecture

```text
Windows-SIEM-Dashboard/
│
├── modules/
│   ├── event_collector.py
│   ├── log_parser.py
│   ├── security_alerts.py
│   └── threat_detection.py
│
├── dashboard/
│   └── visualizations.py
│
├── config/
│   └── settings.py
│
├── data/
│   └── sample_logs.json
│
├── assets/
│   └── style.css
│
├── app.py
├── requirements.txt
└── README.md
```

## 🧰 Technologies Used

- Python
- Streamlit
- Pandas
- Plotly
- Windows Event Logs
- PowerShell

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/ravirajnaik07/Windows-SIEM-Dashboard.git
```

### 2. Navigate into the project

```bash
cd Windows-SIEM-Dashboard
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the environment (Windows PowerShell)

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the dashboard

```bash
streamlit run app.py
```

Open the local address displayed by Streamlit in your browser.

## 📊 Dashboard Modules

| Module           | Purpose                           |
| ---------------- | --------------------------------- |
| Event Collector  | Collects Windows event logs       |
| Log Parser       | Normalizes event information      |
| Threat Detection | Generates severity-based findings |
| Security Alerts  | Creates structured alert records  |
| Dashboard        | Displays monitoring information   |

## 🔍 Current Detection Logic

The current implementation classifies events using their severity:

- HIGH: Critical or Error events
- MEDIUM: Warning events
- LOW: Other event levels

This is basic severity-based alerting. It does not independently confirm malicious activity.

## 🔐 Permissions

Windows may restrict access to certain event logs. The application should be used with logs that the current Windows account is authorized to read.

## 🎯 Project Goal

The goal of SENTINEL SOC is to explore Windows security monitoring, event-log analysis, alert generation, and SOC dashboard development.

## 👨‍💻 Author

**Raviraj Naik**

Aspiring Cybersecurity Professional

Interests:

- SOC Operations
- Blue Team Security
- Threat Detection
- Security Monitoring

## ⚠️ Disclaimer

This project is intended for educational purposes and authorized defensive security monitoring.
