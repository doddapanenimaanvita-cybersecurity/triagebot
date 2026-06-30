import requests

virustotal_api = "a0a1cb67dfd6264396e629c7b4a3f9211482728b6dcfc4e47e4ea7fb510296dc"


def checkip_vt(ip):
	# skip internal ips
	if ip.startswith("10.") or ip.startswith("192.168.") or ip == "N/A":
		return {
			"ip": ip,
			"malicious_count": 0,
			"suspicious_count": 0,
			"note": "internal IP - Skipped"
		}

	url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
	headers = {"x-apikey": virustotal_api}

	try:
		response = requests.get(url,headers=headers)
		data = response.json()

		stats = data["data"]["attributes"]["last_analysis_stats"]
		return {
			"ip": ip,
			"malicious_count": stats.get("malicious",0),
			"suspicious_count": stats.get("suspicious",0),
			"note": "live lookup"
		}

	except Exception as e:
		return {
			"ip": ip,
			"malicious_count": 0,
			"suspicious_count": 0,
			"note": f"lookup failed: {str(e)}"
		}
