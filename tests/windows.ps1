# Installs, updates, uses and uninstalls HomeGuard on a throwaway Windows machine (see .github/workflows/windows.yml). It changes the system: do not
# run it on your own computer. Needs administrator rights and PowerShell 7.
param([Parameter(Mandatory)][string]$Old, [Parameter(Mandatory)][string]$New, [Parameter(Mandatory)][string]$Suricata, [string]$Pictures = '.')
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS) { throw 'This is only for a throwaway machine.' }
$dir = "$env:ProgramFiles\HomeGuard"; $exe = "$dir\HomeGuard.exe"; $link = "$dir\resources\link\homeguard-link.exe"; $version = (Get-Content package.json | ConvertFrom-Json).version
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; $script:bad = 0
$env:HOMEGUARD_TEST_CONTROL = 'http://127.0.0.1:9' # the private link starts but never reaches Tailscale
Add-Type -Namespace W -Name U -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);
public delegate bool E(IntPtr h, IntPtr l); [DllImport("user32.dll")] public static extern bool EnumWindows(E e, IntPtr l);
'@
function Check($name, $ok, $more = '') { if ($ok) { "PASS $name $more" } else { $script:bad++; "FAIL $name $more" } }
function Mine { @(Get-CimInstance Win32_Process | Where-Object { ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($dir, 'OrdinalIgnoreCase')) -or ($_.Name -eq 'powershell.exe' -and $_.CommandLine -like '*monitor.ps1*') }) }
function Names { ((Mine | Group-Object Name | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ') }
function Wait-For($what, $seconds = 20) { $t = [Diagnostics.Stopwatch]::StartNew(); while (-not (& $what)) { if ($t.Elapsed.TotalSeconds -gt $seconds) { return $false }; Start-Sleep -Milliseconds 200 }; $script:took = [math]::Round($t.Elapsed.TotalSeconds, 1); $true }
function Windows { # visible windows of HomeGuard
  $ids = @(Mine | ForEach-Object { [uint32]$_.ProcessId }); $found = [System.Collections.ArrayList]@()
  [void][W.U]::EnumWindows({ param($h, $l) $p = [uint32]0; [void][W.U]::GetWindowThreadProcessId($h, [ref]$p); if ($ids -contains $p -and [W.U]::IsWindowVisible($h)) { $s = [Text.StringBuilder]::new(200); [void][W.U]::GetWindowText($h, $s, 200); if ("$s") { [void]$found.Add([pscustomobject]@{ h = $h; title = "$s" }) } }; $true }, [IntPtr]::Zero)
  , @($found) }
function Close-Window { foreach ($w in Windows) { [void][W.U]::PostMessage($w.h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) } }
function Start-App([string[]]$More = @()) { Start-Process $exe -ArgumentList (@('--remote-debugging-port=9333') + $More) -RedirectStandardOutput "$env:TEMP\hg-$([guid]::NewGuid()).txt" -PassThru }
function Page($x) { node tests/page.js 9333 $x }
function Rules($path) { ((Get-NetFirewallApplicationFilter | Where-Object { [Environment]::ExpandEnvironmentVariables("$($_.Program)") -eq $path } | Get-NetFirewallRule | ForEach-Object { "$($_.Action)/$($_.Profile)" }) | Sort-Object) -join '; ' }
function Install($file) { $t = [Diagnostics.Stopwatch]::StartNew(); $p = Start-Process $file '/S' -PassThru; if (-not $p.WaitForExit(180000)) { throw "$file hangs" }; "  installer: code $($p.ExitCode), $([math]::Round($t.Elapsed.TotalSeconds)) s"; if ($p.ExitCode) { $script:bad++ } }
function Shot($name) { try { Add-Type -AssemblyName System.Windows.Forms, System.Drawing; $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $i = [Drawing.Bitmap]::new($b.Width, $b.Height); $g = [Drawing.Graphics]::FromImage($i); $g.CopyFromScreen(0, 0, 0, 0, $i.Size); $i.Save((Join-Path (Resolve-Path $Pictures) "$name.png")) } catch { "  no picture: $($_.Exception.Message)" } }
function Installed { (Get-Content "$dir\resources\app\package.json" | ConvertFrom-Json).version }

'== An older version, with the rules Windows makes when someone answers its question'
Install $Old; "  version $(Installed)"
foreach ($p in 'TCP', 'UDP') { New-NetFirewallRule -DisplayName 'homeguard-link' -Direction Inbound -Action Allow -Program $link.ToLower() -Protocol $p -Profile Private, Public | Out-Null }
"  link rules before: $(Rules $link)"; Start-App | Out-Null; Check 'old version runs' (Wait-For { (Windows).Count -eq 1 } 60) (Names)

'== Update while the old version is open'
Install $New; Check 'new version installed' ((Installed) -eq $version) (Installed); Check 'old version ended' (Wait-For { (Mine).Count -eq 0 }) (Names)
Check 'link: allowed at home only' ((Rules $link) -eq 'Allow/Private; Allow/Private; Block/Public') (Rules $link); Check 'app: allowed at home only' ((Rules $exe) -notmatch 'Allow/.*(Public|Any)' -and (Rules $exe) -match 'Allow/Private') (Rules $exe)

'== Closing the window'
Start-App | Out-Null; Check 'window opens' (Wait-For { (Windows).Count -eq 1 } 60); Check 'page answers' ((Page "document.title") -eq 'HomeGuard')
"  settings: $(Page "homeguard.call('settings_read').then(r => JSON.stringify(r))")"
$c = Page "homeguard.call('security_check', { fresh: true }).then(r => r.ok && r.data.findings ? 'findings ' + r.data.findings.length + ', not checked ' + r.data.notChecked.map(x => x.check).join() : JSON.stringify(r))"; Check 'security check works' ($c -like 'findings*') $c
Check 'monitor runs' (Wait-For { Mine | Where-Object Name -eq 'powershell.exe' } 30); "  monitor: $(Start-Sleep 12; Page "homeguard.call('monitor_read').then(r => JSON.stringify([r.data.running, r.data.error, r.data.now.conns]))")"
Page "homeguard.call('phone_away', true).then(r => r.ok)" | Out-Null; Check 'private link runs' (Wait-For { Mine | Where-Object Name -eq 'homeguard-link.exe' } 30) (Names)
Start-Sleep 5; Check 'no new firewall rule for the link' ((Rules $link) -eq 'Allow/Private; Allow/Private; Block/Public') (Rules $link)
Close-Window; Check 'it asks the first time' (Wait-For { (Windows).Count -eq 2 }) ((Windows | ForEach-Object title) -join ' + '); Start-Sleep 1; Shot 'question'
$main = [uint32](Mine | Where-Object { $_.Name -eq 'HomeGuard.exe' -and $_.CommandLine -notlike '*--type=*' }).ProcessId; $shell = New-Object -ComObject WScript.Shell; [void]$shell.AppActivate([int]$main); Start-Sleep 1; $shell.SendKeys('{ENTER}')
if (-not (Wait-For { (Windows).Count -eq 0 } 5)) { '  (the key did not reach the question, so the choice is set by the page instead)'; Page "homeguard.call('settings_set', { close: 'background' }).then(r => r.ok)"; Close-Window; Start-Sleep 1; $shell.SendKeys('{ENTER}'); Close-Window }
Check 'window hidden' (Wait-For { (Windows).Count -eq 0 }); Check 'everything keeps running' ((Mine | Where-Object Name -in 'powershell.exe', 'homeguard-link.exe').Count -eq 2) (Names)
Check 'page is idle' ((Page 'document.hidden') -eq 'true'); $a = Page "document.getElementById('state').textContent"; Start-Sleep 8; Check 'no redraw while hidden' ((Page "document.getElementById('state').textContent") -eq $a) $a
Check 'choice remembered' ((Get-Content "$env:LOCALAPPDATA\HomeGuard\background.json") -match 'background')
Shot 'hidden'; $p = Start-App; Check 'starting again shows the window' (Wait-For { (Windows).Count -eq 1 }) "after $script:took s"; Check 'second copy ends' ($p.WaitForExit(10000)); Start-Sleep 1; Check 'page refreshed' ((Page "document.getElementById('state').textContent") -ne $a)
Page "document.getElementById('settingsOpen').click()" | Out-Null; Start-Sleep 1; Shot 'settings'

'== A check that is still going on when the window closes'
Page "document.getElementById('setClose').click(); document.getElementById('check').click(); 1" | Out-Null; Close-Window; [void](Wait-For { (Windows).Count -eq 0 }); $b = Page "[document.hidden, document.getElementById('check').textContent].join()"
Check 'it finishes while hidden' ($b -notmatch 'again' -and (Wait-For { (Page "[document.hidden, document.getElementById('check').textContent].join()") -eq 'true,Check again' } 120)) "$b, then done after $script:took s"; Start-App | Out-Null; [void](Wait-For { (Windows).Count -eq 1 })

'== Starting at sign-in'
Check 'off by default' (-not (Get-ItemProperty $run -Name HomeGuard -ErrorAction SilentlyContinue)); "  $(Page "homeguard.call('settings_set', { login: true }).then(r => JSON.stringify(r))")"
Check 'on for this person' ((Get-ItemProperty $run).HomeGuard -eq "`"$exe`" --background") (Get-ItemProperty $run).HomeGuard

'== Update while it runs in the background, with a check going on'
Page "homeguard.call('security_check', { fresh: true }); 1" | Out-Null; Close-Window; Check 'hidden' (Wait-For { (Windows).Count -eq 0 }); "  running: $(Names)"
Install $New; Check 'nothing old is left' (Wait-For { (Mine).Count -eq 0 } 5) (Names); Check 'sign-in start is kept' ((Get-ItemProperty $run).HomeGuard -like '*--background'); Check 'link rules are kept' ((Rules $link) -eq 'Allow/Private; Allow/Private; Block/Public') (Rules $link)

'== Started by sign-in, then asked to quit'
Start-App '--background' | Out-Null; Check 'starts' (Wait-For { (Mine | Where-Object Name -in 'powershell.exe', 'homeguard-link.exe').Count -eq 2 } 40) (Names); Start-Sleep 4; Check 'no window' ((Windows).Count -eq 0)
$q = Start-Process $exe '--quit' -PassThru; Check '--quit returns' ($q.WaitForExit(20000)); Check 'nothing is left after quitting' (Wait-For { (Mine).Count -eq 0 } 3) "after $script:took s $(Names)"

'== Notifications'
function Toasts { powershell.exe -NoProfile -Command '[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]; try { [Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory("io.github.telieou-source.homeguard") | ForEach-Object { $_.Content.GetXml() } } catch { "ERROR $($_.Exception.Message)" }' }
$lnk = (New-Object -ComObject Shell.Application).Namespace("$env:ProgramData\Microsoft\Windows\Start Menu\Programs").ParseName('HomeGuard.lnk'); "  Start menu entry: $($lnk.Name), known to Windows as $($lnk.ExtendedProperty('System.AppUserModel.ID'))"; Check 'the Start menu entry carries the name that notifications use' ($lnk.ExtendedProperty('System.AppUserModel.ID') -eq 'io.github.telieou-source.homeguard')
Start-App | Out-Null; [void](Wait-For { (Windows).Count -eq 1 } 60); "  settings: $(Page "homeguard.call('settings_read').then(r => JSON.stringify(r.data))")"
Page "homeguard.call('notify_try').then(r => r.ok)" | Out-Null; Start-Sleep 4; $x = Toasts; Check 'a test notification reaches Windows' ("$x" -match 'HomeGuard notifications work') "$x $(Page "homeguard.call('settings_read').then(r => r.data.notifyProblem)")"; Shot 'notification-test'
# A program whose signature no longer fits its file, which HomeGuard rates High: a copy of Node with one harmless text changed.
$odd = "$env:TEMP\secret-name.exe"; $b = [IO.File]::ReadAllBytes((Get-Command node).Source); $s = [Text.Encoding]::ASCII.GetString($b, 0, 400); $i = $s.IndexOf('This program'); $b[$i] = [byte][char]'t'; [IO.File]::WriteAllBytes($odd, $b); "  signature: $((Get-AuthenticodeSignature $odd).Status)"
"const go = () => { const c = require('tls').connect(443, 'github.com', { servername: 'github.com' }); c.on('error', () => {}); c.on('close', () => setTimeout(go, 500)); }; go(); setTimeout(() => process.exit(), 150000);" | Set-Content "$env:TEMP\online.js"
function News { @([regex]::Matches("$(Toasts)", '<text>([^<]*New High alert[^<]*|\d+ new High alerts)</text>\s*<text>([^<]*)</text>') | ForEach-Object { "$($_.Groups[1].Value): $($_.Groups[2].Value)" }) }
Close-Window; [void](Wait-For { (Windows).Count -eq 0 }); $p = Start-Process $odd "`"$env:TEMP\online.js`"" -PassThru -WindowStyle Hidden; Start-Sleep 30
"  it runs: $(-not $p.HasExited), online: $(@(Get-NetTCPConnection -OwningProcess $p.Id -State Established -ErrorAction SilentlyContinue).Count), monitor: $(Page "homeguard.call('monitor_read').then(r => JSON.stringify([r.data.running, r.data.error, r.data.live.filter(c => c.process === 'secret-name').length, r.data.alerts.map(a => a.severity + ' ' + a.title)]))")"
$high = Page "homeguard.call('monitor_read').then(r => r.data.alerts.filter(a => a.severity === 'high').map(a => a.title).join())"; $x = @(News); Check 'a High alert is raised' ($high -match 'secret-name') $high; Check 'and gives one notification' ($x.Count -eq 1 -and $x[0] -cmatch '^New High alert: ') ($x -join ' | '); Check 'it names neither program nor address' ($x.Count -gt 0 -and "$x" -notmatch 'secret|\d+\.\d+\.\d+') ; Shot 'notification-high'
Start-Sleep 70; Check 'told once' (@(News).Count -eq 1) "$(@(News).Count)"; Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
New-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\io.github.telieou-source.homeguard' -Force | New-ItemProperty -Name Enabled -Value 0 -PropertyType DWord | Out-Null; $w = Page "homeguard.call('settings_read').then(r => r.data.notifyProblem)"; Check 'says when Windows blocks them' ($w -match 'turned off for HomeGuard') $w; Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\io.github.telieou-source.homeguard' -Recurse
[void](Start-Process $exe '--quit' -PassThru).WaitForExit(20000)

'== The Claude connector, run from another folder'
$copy = "$env:TEMP\connector"; Copy-Item server $copy -Recurse
function Connector { $in = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"security_check"}}'; $q = [Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]@{ FileName = (Get-Command node).Source; Arguments = "`"$copy\index.js`""; RedirectStandardInput = $true; RedirectStandardOutput = $true; UseShellExecute = $false }); for ($k = 0; $k -lt 4; $k++) { $q.StandardInput.WriteLine($in); $o = ($q.StandardOutput.ReadLine() | ConvertFrom-Json).result.content[0].text | ConvertFrom-Json; if ($o.findings) { break } }; $q.Kill(); $o }
# The real helper, which opens real connections to Tailscale's servers without signing in to anything.
function Helper($file, $name) { $i = [Diagnostics.ProcessStartInfo]@{ FileName = $file; Arguments = "-dir `"$env:TEMP\$name`" -port 47801 -name homeguard-test"; RedirectStandardInput = $true; RedirectStandardOutput = $true; UseShellExecute = $false }; $q = [Diagnostics.Process]::Start($i); $q.StandardInput.WriteLine([Convert]::ToBase64String([byte[]](1..32))); $q }
$far = "$env:TEMP\homeguard-link.exe"; Copy-Item $link $far; $h1 = Helper $link 'h1'; $h2 = Helper $far 'h2'; Start-Sleep 12
$tcp = @(Get-NetTCPConnection -OwningProcess $h1.Id -State Established -ErrorAction SilentlyContinue | Where-Object RemoteAddress -notmatch '^(127\.|::1)'); $udp = @(Get-NetUDPEndpoint -OwningProcess $h1.Id | ForEach-Object LocalPort | Sort-Object -Unique)
$o = Connector; $t = @($o.findings | Where-Object title -match 'homeguard-link' | ForEach-Object evidence); "  connections of the installed helper: $($tcp.Count), findings about a helper: $($t -join ' | ')"
Check 'the installed helper was online during the check' ($tcp.Count -gt 0); Check 'the connector does not report the installed helper' (-not ($t -match [regex]::Escape($link))); Check 'a copy elsewhere is reported' ([bool]($t -match 'Temp'))
$h1.StandardInput.Close(); $said = $h1.StandardOutput.ReadToEnd() -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json }; $h2.StandardInput.Close(); [void]$h1.WaitForExit(8000); [void]$h2.WaitForExit(8000)
$open = @($said | Where-Object socket | ForEach-Object socket | Where-Object remote | ForEach-Object { "$($_.port)|$($_.remote -replace '[\[\]]')" }); $miss = @($tcp | Where-Object { $open -notcontains "$($_.LocalPort)|$($_.RemoteAddress):$($_.RemotePort)" }); $ports = @($said | Where-Object udp | ForEach-Object udp | Sort-Object -Unique)
Check 'the helper reports every connection Windows lists for it' ($miss.Count -eq 0) "reported $($open.Count)"; Check 'and its UDP ports' ($udp.Count -gt 0 -and -not ($ports | Where-Object { $udp -notcontains $_ })) "helper $($ports -join ',') Windows $($udp -join ',')"
$s = @($o.findings | Where-Object title -match '^HomeGuard starts when'); Check 'the connector names the sign-in entry as HomeGuards own' ($s.Count -eq 1 -and $s[0].severity -eq 'info' -and -not ($o.findings | Where-Object title -match 'startup program: HomeGuard')) "$($s.title)"
"  not checked: $(($o.notChecked | ForEach-Object { "$($_.check): $($_.reason)" }) -join ' | ')"

'== Detection after a sign-in start (with a stand-in for Suricata and Npcap)'
function Dog { @(Get-Process suricata -ErrorAction SilentlyContinue).Count }
function Ids { Page "homeguard.call('ids_read').then(r => r.data.state + ' | ' + r.data.message)" }
function Choice { (Get-Content "$env:LOCALAPPDATA\HomeGuard\detection.json" -ErrorAction SilentlyContinue | ConvertFrom-Json).on }
function Quit { (Start-Process $exe '--quit' -PassThru).WaitForExit(20000) | Out-Null; Check '  quit leaves nothing' (Wait-For { (Mine).Count -eq 0 -and (Dog) -eq 0 } 5) "$(Names) suricata x$(Dog)" }
Check 'nothing remembered before the first time' ($null -eq (Choice))
Start-App | Out-Null; Page "homeguard.call('ids_start').then(r => r.ok)" | Out-Null; Start-Sleep 3; "  $(Ids)"; Check 'Start detection is remembered' ((Choice) -eq $true); Quit; Check 'quitting does not change it' ((Choice) -eq $true)
Start-App '--background' | Out-Null; Start-Sleep 12; Start-App | Out-Null; Start-Sleep 2; $i = Ids; Check 'missing Suricata: off, with the reason' ($i -like 'off |*so it is off. Suricata is not installed yet.') $i; Quit
mkdir "$env:ProgramFiles\Suricata", "$env:SystemRoot\System32\Npcap" -Force | Out-Null; Copy-Item $Suricata "$env:ProgramFiles\Suricata\suricata.exe"; 'x' | Set-Content "$env:SystemRoot\System32\Npcap\wpcap.dll"
Start-App '--background' | Out-Null; Start-Sleep 12; Start-App | Out-Null; Start-Sleep 2; $i = Ids; Check 'missing rules: off, with the reason' ($i -like 'off |*Get the detection rules first.') $i; Quit
mkdir "$env:LOCALAPPDATA\HomeGuard\ids" -Force | Out-Null; 'alert dns any any -> any any (msg:"x"; sid:1;)' | Set-Content "$env:LOCALAPPDATA\HomeGuard\ids\homeguard.rules"; '{"at":1,"count":1}' | Set-Content "$env:LOCALAPPDATA\HomeGuard\ids\rules.json"
Start-App '--background' | Out-Null; Check 'detection comes back on by itself' (Wait-For { (Dog) -eq 1 } 60) "after $script:took s"; Start-Sleep 4; Check 'still no window' ((Windows).Count -eq 0)
Install $New; Check 'update ends detection too' (Wait-For { (Mine).Count -eq 0 -and (Dog) -eq 0 } 5) "$(Names) suricata x$(Dog)"; Check 'update does not change the choice' ((Choice) -eq $true)
Start-App '--background' | Out-Null; [void](Wait-For { (Dog) -eq 1 } 60); Start-Sleep 3; Mine | Where-Object Name -ne 'powershell.exe' | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; Start-Sleep 7; "  after a crash: $(Names) suricata x$(Dog)"; Check 'a crash does not change the choice' ((Choice) -eq $true)
Start-App '--background' | Out-Null; Start-Sleep 15; Check 'back on after a crash, with one Suricata' ((Dog) -eq 1) "x$(Dog)"
Start-App | Out-Null; Start-Sleep 2; $i = Ids; Check 'the page agrees' ($i -like 'on |*') $i; Page "homeguard.call('ids_stop').then(r => r.ok)" | Out-Null; Check 'Stop detection is remembered' ((Wait-For { (Dog) -eq 0 } 5) -and (Choice) -eq $false); Quit
Start-App '--background' | Out-Null; Start-Sleep 12; Check 'stays off after Stop' ((Dog) -eq 0); Quit

'== A new person: no rules yet'
Get-NetFirewallApplicationFilter | Where-Object { [Environment]::ExpandEnvironmentVariables("$($_.Program)") -eq $link } | Get-NetFirewallRule | Remove-NetFirewallRule
Install $New; Check 'link: no way in' ((Rules $link) -eq 'Block/Any') (Rules $link); Start-App | Out-Null; [void](Wait-For { Mine | Where-Object Name -eq 'homeguard-link.exe' } 40); Start-Sleep 8; Check 'Windows adds no rule of its own' ((Rules $link) -eq 'Block/Any') (Rules $link); Shot 'new-person'

'== Uninstall while it runs'
Start-Process (Get-ChildItem $dir -Filter 'Uninstall*.exe').FullName '/S' -Wait; Check 'files gone' (Wait-For { -not (Test-Path $exe) } 90); Check 'nothing runs' (Wait-For { (Mine).Count -eq 0 } 10) (Names); Start-Sleep 3
Check 'sign-in start removed' (-not (Get-ItemProperty $run -Name HomeGuard -ErrorAction SilentlyContinue)); Check 'firewall rules removed' (-not "$(Rules $exe)$(Rules $link)") "$(Rules $exe)$(Rules $link)"
"DONE $script:bad failed"; exit [int]($script:bad -gt 0)
