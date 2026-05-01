# 📧 Phishing Email Detection & Analysis Lab (Splunk SIEM)

## 📌 Project Overview

This project simulates a real-world Security Operations Center (SOC) use case by detecting and analyzing phishing email activity using Splunk.

A dataset of 1500+ simulated email logs was generated to mimic enterprise mail gateway traffic, including phishing indicators such as spoofed domains, malicious URLs, suspicious attachments, and authentication failures.

---

## 🎯 Objectives

* Detect phishing emails using SIEM (Splunk)
* Perform IOC analysis (domains, URLs, attachments)
* Implement risk-based alerting
* Identify phishing campaigns
* Simulate SOC investigation workflow

---

## 🧱 Architecture

* Splunk Enterprise (SIEM)
* Simulated Email Gateway Logs (CSV)
* Detection Rules (SPL)
* Dashboard Visualizations
* Incident Response Playbook

---

## 🔍 Key Features

### ✅ Phishing Detection

* Identified suspicious senders (typosquatting domains)
* Detected malicious attachments (.xlsm, .html)
* Flagged urgent phishing subjects

### ✅ Email Authentication Analysis

* Analyzed SPF, DKIM, and DMARC failures
* Detected spoofed and unauthenticated senders

### ✅ Risk-Based Alerting

* Developed scoring model using multiple indicators
* Categorized emails into High, Medium, Low risk

### ✅ Campaign Detection

* Identified bulk phishing attacks targeting multiple users
* Correlated sender and subject patterns

### ✅ Dashboard Visualization

* Top phishing senders
* Geographic origin of attacks
* High-risk email trends
* Campaign activity

---

## 🚨 Sample Detection Query

```spl
index=email_logs
| eval risk=0
| eval risk=risk + if(match(sender,"micr0soft|companny|goog1e"),2,0)
| eval risk=risk + if(match(subject,"Urgent|Password|Verify"),1,0)
| eval risk=risk + if(file_type="xlsm" OR file_type="html",2,0)
| eval risk=risk + if(spf_status="fail",1,0)
| eval risk=risk + if(dkim_status="fail",1,0)
| eval risk=risk + if(dmarc_status="fail",1,0)
| eval risk_level=case(risk>=5,"High", risk>=3,"Medium", true(),"Low")
```

---  
## 🛠️ Skills Demonstrated

* SIEM (Splunk)
* Log Analysis
* Threat Detection
* Phishing Analysis
* Incident Response
* Dashboarding
* Security Monitoring

---

## 📈 Outcome

This project demonstrates hands-on SOC analyst capabilities including detection engineering, alert triage, phishing investigation, and threat visualization using Splunk.

---
