package main

import (
	"context"
)

func analyzeReport(src string, demo bool, domain string) *Report {
	r := convert(analyze(src, demo), "Channel Plan Analysis", firstNonEmpty(src, "synthetic-demo"))
	if obs, err := loadAPObs(src, demo); err == nil {
		for _, f := range regComplianceFindings(obs, domain) {
			r.AddFinding(f)
		}
		r.Add("Regulatory domain", domain)
	}
	return r
}

func moduleAnalyze(ctx context.Context) {
	printHeader("Analyze Wi-Fi Site Survey")
	hintMsg("Feed a survey CSV: BSSID,SSID,Channel,RSSI,Width (one AP per line).")
	hintMsg("Regulatory domain = " + CFG.Domain + " (change in Settings).")
	p := askFile("Site-survey CSV file")
	finishReport(analyzeReport(cleanPath(p), false, CFG.Domain))
}

func moduleChannelMaps(ctx context.Context) {
	printHeader("Wi-Fi Channel Maps")
	r := channelMapReport()
	finishReport(r)
}

func moduleRegDomains(ctx context.Context) {
	printHeader("Regulatory Domains")
	r := regDomainReport()
	r.Print()
	finishReport(r)
}

func moduleDemo(ctx context.Context) {
	printHeader("Synthetic Demo")
	finishReport(analyzeReport("", true, CFG.Domain))
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Analyze Survey", "Plan channels from a site-survey CSV", moduleAnalyze},
		{"2", cCyan, "Channel Maps", "2.4 / 5 / 6 GHz channel reference", moduleChannelMaps},
		{"3", cCyan, "Reg Domains", "Regulatory-domain limits reference", moduleRegDomains},
		{"4", cMagenta, "Demo", "Run the analyzer on a synthetic survey", moduleDemo},
		{"S", cYellow, "Settings", "Rows", moduleSettings},
		{"H", cYellow, "History", "View & search past runs", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("Offline Wi-Fi channel planner. It reads a site-survey CSV you already",
		"collected (BSSID,SSID,Channel,RSSI,Width), scores per-channel interference",
		"across 2.4/5/6 GHz, recommends the least-congested non-overlapping channels",
		"and a scan dwell plan, and includes channel-map and regulatory references.")
	h.End()
	h.Hdr("INPUT  (survey CSV)")
	h.Rows("BSSID,SSID,Channel,RSSI,Width       e.g.  00:11:22:aa:bb:01,HomeNet,6,-45,20",
		"Channel is 1-14 (2.4), 36-177 (5) or 1-233 (6); Width in MHz (20/40/80/160).")
	h.End()
	h.Hdr("IMPORTANT")
	h.Rows("OChanHop never keys a radio or transmits. Operate within your local",
		"regulatory domain — channel/power limits are legally binding.")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OChanHop --help",
		"OChanHop --analyze survey.csv --json",
		"OChanHop --channels          OChanHop --regdomains",
		"OChanHop --demo")
	h.End()
}
