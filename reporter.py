from datetime import datetime

def generate_report(alerts):
	
	timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
	filename_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
	output_file = f"triage_report_{filename_timestamp}.html"

	sorted_alerts = sorted(alerts, key=lambda x: x.get("score",0), reverse=True)
	
	# color map
	colors = {
		"CRITICAL!!!": "#fee2e2",
		"HIGH": "#ffedd5",
		"MEDIUM": "#fefce8",
		"LOW": "#f0fdf4"
	}

	border_colors = {
		"CRITICAL!!!": "#ef4444",
		"HIGH": "#f97316",
		"MEDIUM": "#eab308",
		"LOW": "#22c55e"
	}

	# alert cards in html
	cards_html = ""
	for a in sorted_alerts:
		risk = a.get("risk_level","LOW")
		bg = colors.get(risk,"#f9fafb")
		border = border_colors.get(risk,"#e5e7eb")
		cards_html += f"""
		<div style="background:{bg}; border-left: 5px solid {border}; border-radius:8px; padding:16px 20px; margin-bottom:16px;">
			<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
				<span style="font-size:18px; font-weight:600;">{a.get('type','Unknown')}</span>
				<span style="font-size:15px; font-weight:600;">{risk} &nbsp;(score:{a.get('score',0)})</span>
			</div>
			<table style="width:100%; font-size::14px; border-collapse:collapse;">
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280; width:140px;">Alert ID</td>
					<td>{a.get('id','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">Timestamp</td>
                                        <td>{a.get('timestamp','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">Source IP</td>
                                        <td>{a.get('src_ip','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">Hostname</td>
                                        <td>{a.get('hostname','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">User</td>
                                        <td>{a.get('user','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">SIEM Severity</td>
                                        <td>{a.get('severity','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">VT Malicious</td>
                                        <td>{a.get('vt_malicious','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">VT Suspicious</td>
                                        <td>{a.get('vt_suspicious','N/A')}</td></tr>
				<tr><td style="padding:3px 12px 3px 0; color:#6b7280;">Description</td>
                                        <td>{a.get('description','N/A')}</td></tr>
			</table>
		</div>"""

	# count by risk level
	counts = {"CRITICAL!!!":0, "HIGH":0, "MEDIUM":0, "LOW":0}
	for a in alerts:
		level = a.get("risk_level","LOW")
		if level in counts:
			counts[level] += 1

	timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
	
	html = f"""<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8"
	<title>Triage Report</title>
	<style>
		body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#f9fafb; color:#111827; margin:0; padding:32px; }}
		.container {{ max-width:820px; margin:0 auto; }}
		h1 {{ font-size:24px; font-weight:700; margin-bottom:4px; }}
		.meta {{ color:#6b7280; font-size:14px; margin-bottom:24px; }}
		.summary {{ display:flex; gap:12px; margin-bottom:28px; flex-wrap:wrap; }}
		.summary-card {{ border-radius:8px; padding:12px 20px; flex:1; min-width:120px; text-align:center; }}
		.summary-card .count {{ font-size:28px; font-weight:700; }}
		.summary-card .label {{ font-size:12px; color:#6b7280; margin-top:2px; }}
	</style>
</head>
<body>
<div class="container">
	<h1> Alert Triage Report</h1>
	<div class="meta">Generated: {timestamp} &nbsp;|&nbsp; Total alerts: {len(alerts)}</div>
	
	<div class="summary">
		<div class="summary-card" style="background:#fee2e2;">
			<div class="count" style="color: #ef4444;">{counts['CRITICAL!!!']}</div>
			<div class="label">CRITICAL</div>
		</div>
		<div class="summary-card" style="background:#ffedd5;">
                        <div class="count" style="color: #f97316;">{counts['HIGH']}</div>
                        <div class="label">HIGH</div>
                </div>
		<div class="summary-card" style="background:#fefce8;">
                        <div class="count" style="color: #eab308;">{counts['MEDIUM']}</div>
                        <div class="label">MEDIUM</div>
                </div>
		<div class="summary-card" style="background:#f0fdf4;">
                        <div class="count" style="color: #22c55e;">{counts['LOW']}</div>
                        <div class="label">LOW</div>
                </div>
	</div>
	
	{cards_html}
</div>
</body>
</html>"""

	with open(output_file, "w") as f:
		f.write(html)

	print(f"\n Report saved to: {output_file}")





