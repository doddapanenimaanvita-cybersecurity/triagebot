

def score_alert(parsed):
	score = 0

	# malicious score count
	vt = parsed.get("vt_malicious",0)
	if vt>= 10:
		score += 3
	elif  vt >= 3:
		score += 2
	elif vt >= 1:
		score += 1
	
	# severity factor
	severity = parsed.get("severity","").upper()
	if severity == "HIGH":
		score += 3
	elif severity == "MEDIUM":
		score += 2
	elif severity == "LOW":
		score += 1

	# alert type factor
	alert_type = parsed.get("type","")
	high_risk = ["Supicious Login","Malware Hash Detected"]
	medium_risk = ["Outbound Data Transfer"]

	if alert_type in high_risk:
		score += 2
	elif alert_type in medium_risk:
		score += 1

	# score risk level
	if score >= 7:
		risk = "CRITICAL!!!"
	elif score >= 5:
		risk = "HIGH"
	elif score >= 3:
		risk = "MEDIUM"
	else:
		risk = "LOW"

	return {
		"risk_level": risk,
		"score": score
	}
