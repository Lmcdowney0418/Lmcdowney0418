SOC Analyst Quick-Reference Cheat Sheet (Splunk, Wireshark & Windows)


1. Splunk (SPL) Investigation Queries


Top Talkers & Traffic Volume

spl
index=* sourcetype=stream:http
| stats count by src_ip, dest_ip, http_method, status
| sort -count
Use code with caution.

Hunting Suspicious Process Execution (Sysmon Event ID 1)

spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search ParentImage IN ("*winword.exe", "*excel.exe", "*powershell.exe", "*w3wp.exe", "*httpd.exe")
| table _time, host, User, ParentImage, Image, CommandLine
Use code with caution.

Detecting PowerShell Encoded Commands

spl
index=* (CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*" OR CommandLine="*FromBase64String*")
| table _time, host, User, Image, CommandLine
Use code with caution.

DNS Tunneling / Long Subdomain Detection

spl
index=* sourcetype=stream:dns
| eval query_length=len(query)
| where query_length > 50
| stats count values(query) by src_ip
Use code with caution.

2. Wireshark Display Filters


Goal	Wireshark Filter
Filter specific IP (source or destination)
	ip.addr == 10.10.10.5
Filter HTTP POST requests (uploads/logins)
	http.request.method == "POST"
Search packet payloads for keywords
	frame contains "password"
Filter DNS queries for a specific domain
	dns.qry.name contains "evil"
Isolate TCP SYN scans (new connections)
	tcp.flags.syn == 1 and tcp.flags.ack == 0
Exclude noisy ARP and DNS traffic
	!(arp or dns)


3. High-Value Windows Event IDs


Event ID	Log Source	What It Indicates
4624
	Security	Successful logon (Check Logon Type: 2=Interactive, 3=Network, 10=RDP)
4625
	Security	Failed logon (Brute-force / password spraying indicator)
4672
	Security	Special privileges assigned to new logon (Admin/SYSTEM access)
4688
	Security	New process created (Enable command-line auditing for visibility)
7045
	System	New service installed (Common persistence & lateral movement)
4104
	PowerShell	PowerShell Script Block Logging (Captures de-obfuscated scripts)
1 / 3 / 11
	Sysmon	Process Creation (1), Network Connection (3), File Creation (11)
