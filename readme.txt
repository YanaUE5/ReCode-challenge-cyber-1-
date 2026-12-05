# Firewall Rule Analyzer

CLI tool for static analysis of `iptables-save` rule files: flags risky open ports,
duplicate rules, and conflicting rules, groups rules, and prints a report in the terminal.

**Keywords:** `iptables`, `firewall-analyzer`, `network-security`

## Requirements

- Python 3.9+ (standard library only)
- Linux / macOS / WSL

## Usage

```bash
python3 firewall_rule_analyzer.py rules_sample.txt
python3 firewall_rule_analyzer.py rules_sample.txt --group-by source
python3 firewall_rule_analyzer.py rules_sample.txt --deep
python3 firewall_rule_analyzer.py rules_sample.txt --json
sudo iptables-save | python3 firewall_rule_analyzer.py -