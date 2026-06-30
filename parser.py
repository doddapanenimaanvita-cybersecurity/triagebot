import json
from virustotal import checkip_vt
from scorer import score_alert
from reporter import generate_report

# load alerts
def load_alerts(filepath):
	with open(filepath, "r") as f:
		alerts = json.load(f)
	return alerts

# parse alerts
def parse_alerts(alert):
	return {
		"id": alert.get("id","unknown"),
		"timestamp": alert.get("timestamp","unknown"),
		"type": alert.get("type","unknown"),
		"src_ip": alert.get("src_ip","unknown"),
		"hostname": alert.get("hostname","unknown"),
		"user": alert.get("user","unknown"),
		"severity": alert.get("severity","unknown").upper(),
		"description": alert.get("description","")
	}

# print alert
def print_alert(parsed):
	print("=" * 50)
	print(f" ID: {parsed['id']}")
	print(f" Time: {parsed['timestamp']}")
	print(f" Type: {parsed['type']}")
	print(f" Source IP: {parsed['src_ip']}")
	print(f" Hostname: {parsed['hostname']}")
	print(f" User: {parsed['user']}")
	print(f" Severity: {parsed['severity']}")
	print(f" Description: {parsed['description']}")
	print(f"  VT Malicious: {parsed.get('vt_malicious','N/A')}")
	print(f"  VT Suspicious: {parsed.get('vt_suspicious','N/A')}")
	print(f"  VT Note: {parsed.get('vt_note','N/A')}")
	print(f"  Score: {parsed.get('score','N/A')}")
	print(f"  Risk Level: {parsed.get('risk_level','N/A')}")

# main function
def main():
	alerts = load_alerts("alerts.json")
	print(f"\nLoaded {len(alerts)} alerts\n")

#	parsed_alerts = []
	all_parsed = []

	for alert in alerts:
		parsed = parse_alerts(alert)
		
		print(f"Checking IP {parsed['src_ip']}...")
		vt_result = checkip_vt(parsed['src_ip'])
		parsed["vt_malicious"] = vt_result["malicious_count"]
		parsed["vt_suspicious"] = vt_result["suspicious_count"]
		parsed["vt_note"] = vt_result["note"]
		
		# score alert
		result = score_alert(parsed)
		parsed["risk_level"] = result["risk_level"]
		parsed["score"] = result["score"]
	
		print_alert(parsed)
#		parsed_alerts.append(parsed)
		all_parsed.append(parsed)
		
	print("=" * 50)
	print(f"\nDone. Parsed {len(all_parsed)} alerts successfully.")

	generate_report(all_parsed)

if __name__ == "__main__":
	main()
