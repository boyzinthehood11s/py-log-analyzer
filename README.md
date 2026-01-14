# Python Log Analyzer

## Overview
This project is a Python-based log analysis tool designed to detect suspicious authentication behavior such as brute-force attacks by analyzing system log files.

## What the Tool Does
- Reads authentication logs
- Identifies failed login attempts
- Counts repeated failures from the same IP address
- Flags suspicious activity using a threshold-based approach
- Generates a structured security report

## Why This Matters
Security incidents are detected through patterns, not single events.  
This project demonstrates defensive security thinking and SOC-level analysis.

## Security Concepts Demonstrated
- Log analysis
- Brute-force detection
- Behavioral analysis
- Threshold-based alerting

## Technologies Used
- Python
- argparse
- collections.Counter
- Linux authentication logs

## Example Use Case
- SOC Analyst detection workflow
- Blue Team monitoring
- Incident investigation

## Disclaimer
This project is for educational and defensive security purposes only.
