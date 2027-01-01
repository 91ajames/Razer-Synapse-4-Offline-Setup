@echo off
setlocal EnableExtensions DisableDelayedExpansion
title Test UnSynapsed Firmware
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -STA -Command ^
 "$ErrorActionPreference = 'Stop'; " ^
 "Add-Type -AssemblyName System.Windows.Forms; " ^
 "$nl = [Environment]::NewLine; " ^
 "function Find-RazerDocker { " ^
   "if ($env:ALL_PROXY -or $env:HTTPS_PROXY -or $env:HTTP_PROXY) { throw 'An existing application proxy takes precedence.' }; " ^
   "$names = 'apps.razer.com','razer.home.arpa'; " ^
   "$ip = $null; " ^
   "foreach ($domain in $names) { " ^
     "try { $result = @([Net.Dns]::GetHostAddresses($domain) | ForEach-Object { $_.ToString() } | Sort-Object -Unique) } catch { throw ('Could not resolve ' + $domain) }; " ^
     "if ($result.Count -ne 1 -or $result[0] -notmatch '\A(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)') { throw ($domain + ' does not point to one private IPv4 address.') }; " ^
     "if ($ip -and $ip -ne $result[0]) { throw 'The two Razer names point to different addresses.' }; " ^
     "$ip = $result[0]; " ^
   "}; " ^
   "$tool = [IO.Path]::Combine([Environment]::SystemDirectory,'curl.exe'); " ^
   "$list = 'http://' + $ip + '/redirect/razer-hosts.txt'; " ^
   "$code = '\n' + [char]37 + '{http_code}'; " ^
   "$rows = @(& $tool -q -4 -s --noproxy $ip --max-time 3 --max-filesize 16384 --write-out $code $list); " ^
   "if ($LASTEXITCODE -ne 0 -or $rows[-1] -ne '200') { throw 'The local Docker host list did not respond with HTTP 200.' }; " ^
   "$lines = @($rows | ForEach-Object { $_.Trim() }); " ^
   "foreach ($key in ('# BEGIN local Razer mirror','razer.home.arpa','apps.razer.com','manifest3.razerapi.com','# END local Razer mirror')) { " ^
     "if ($lines -cnotcontains $key) { throw 'The local service did not return the expected Razer host list.' }; " ^
   "}; " ^
   "return $ip; " ^
 "}; " ^
 "$name = 'UnSynapsed firmware test'; " ^
 "$curl = [IO.Path]::Combine([Environment]::SystemDirectory,'curl.exe'); " ^
 "$details = 'Razer Docker not detected. No firmware request was sent.'; " ^
 "Write-Host 'Checking for Razer Docker. A match triggers a sample firmware lookup only.'; " ^
 "try { " ^
   "if (-not [IO.File]::Exists($curl)) { throw 'Windows curl.exe is required.' }; " ^
   "$ip = Find-RazerDocker; " ^
   "$details = 'Razer Docker detected.'; " ^
   "$pct = [string][char]37; " ^
   "$fmt = '\n' + $pct + '{http_connect}|' + $pct + '{http_code}|' + $pct + '{remote_ip}|' + $pct + '{local_ip}'; " ^
   "$url = 'https://apps.razer.com/synapse/products/170/mw/manifest.json'; " ^
   "$via = 'http://' + $ip + ':80'; " ^
   "$raw = @(& $curl -q -4 -s --proxy $via --noproxy localhost --connect-timeout 6 --max-time 15 --max-filesize 131072 --write-out $fmt $url); " ^
   "$rc = $LASTEXITCODE; " ^
   "if (-not $raw.Count) { throw ('Windows curl error ' + $rc) }; " ^
   "$stat = $raw[-1].Split('|'); " ^
   "if ($stat.Count -ne 3) { throw ('Unexpected result from Windows curl. Exit code ' + $rc) }; " ^
   "$details += $nl + 'CONNECT ' + $stat[0] + '   HTTP ' + $stat[1]; " ^
   "if ($stat[0] -eq '403') { throw 'Docker refused this tunnel. Ask the server owner to check ENCRYPT mode and approval for this PC. No app setting is required.' }; " ^
   "if ($stat[0] -eq '502') { throw 'Docker could not reach the upstream server. Check its public DNS and Internet connection.' }; " ^
   "if ($stat[0] -eq '503') { throw 'The proxy is busy. Try again shortly.' }; " ^
   "if ($stat[0] -ne '200') { throw ('No tunnel. Check the Docker HTTP port and network. Windows curl exit ' + $rc) }; " ^
   "if ($rc -in 35,60,77) { throw ('Windows could not verify or complete TLS. Leave verification enabled. Curl exit ' + $rc) }; " ^
   "if ($rc -ne 0 -or $stat[2] -ne $ip) { throw ('The proxy transfer did not complete as expected. Curl exit ' + $rc) }; " ^
   "if ($stat[1] -ne '200') { throw 'The tunnel opened, but Razer did not return HTTP 200 for the sample.' }; " ^
   "$body = $raw[0..($raw.Count-2)] -join $nl; " ^
   "try { $m = ConvertFrom-Json -InputObject $body } catch { throw 'The response was not a valid JSON manifest.' }; " ^
   "if ([string]$m.deviceName -notmatch '\A(?:Razer )?Basilisk V3 Pro\z') { throw 'Unexpected sample manifest identity.' }; " ^
   "$version = [string]$m.latestFirmwareInfo.version; " ^
   "if ($version -notmatch '\A[0-9]{1,6}(?:\.[0-9]{1,6}){1,5}\z') { $version = 'No version listed' }; " ^
 "} catch { " ^
   "[void][System.Windows.Forms.MessageBox]::Show($details + $nl + $nl + $_.Exception.Message,$name,'OK','Warning'); " ^
   "exit 1; " ^
 "}; " ^
 "$ok = 'PASS   Windows verified the HTTPS connection.' + $nl + $details + $nl + $nl + 'Basilisk V3 Pro sample   ' + $version + $nl + 'This is a public listing. No device was scanned.' + $nl + $nl + 'Open UnSynapsed once through this proxy? First exit it from the tray. Yes lets you select the EXE. No finishes the test.' + $nl + $nl + 'Only use this on your trusted LAN. Other HTTPS requests in the app may be blocked.'; " ^
 "if ([System.Windows.Forms.MessageBox]::Show($ok,$name,'YesNo','Information','Button2') -ne 'Yes') { exit 0 }; " ^
 "try { " ^
   "if (Get-Process -Name UnSynapsed -ErrorAction SilentlyContinue) { throw 'Exit UnSynapsed from the system tray first. Your connection test passed.' }; " ^
   "$select = New-Object System.Windows.Forms.OpenFileDialog; " ^
   "$select.Title = 'Choose your own installed UnSynapsed.exe'; " ^
   "$select.Filter = 'UnSynapsed.exe|UnSynapsed.exe'; " ^
   "$select.CheckFileExists = $true; " ^
   "$select.RestoreDirectory = $true; " ^
   "if ($select.ShowDialog() -ne 'OK') { exit 0 }; " ^
   "$exe = [IO.Path]::GetFullPath($select.FileName); " ^
   "$select.Dispose(); " ^
   "if ([IO.Path]::GetFileName($exe) -ine 'UnSynapsed.exe' -or $exe -notmatch '\A[A-Za-z]:\\' -or -not [IO.File]::Exists($exe)) { throw 'Select your local UnSynapsed.exe.' }; " ^
   "$dir = [IO.Path]::GetDirectoryName($exe); " ^
   "$confirmed = Find-RazerDocker; " ^
   "if ($confirmed -ne $ip) { throw 'The network changed. Run the test again.' }; " ^
   "$env:HTTPS_PROXY = 'http://' + $ip + ':80'; " ^
   "$env:NO_PROXY = 'localhost,127.0.0.1,::1,github.com,.github.com,githubusercontent.com,.githubusercontent.com'; " ^
   "Start-Process -FilePath $exe -WorkingDirectory $dir; " ^
 "} catch { " ^
   "[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message,$name,'OK','Error'); " ^
   "exit 1; " ^
 "}; "
if errorlevel 1 exit /b 1
endlocal
exit /b 0
