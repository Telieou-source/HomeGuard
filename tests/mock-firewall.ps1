# Runs firewall.ps1 against a made-up rule list: "Action/Profile[/Protocol[/Program[/Off]]]", separated by ";". Program: app (default), link or a path.
# Names are unhelpful on purpose, as Windows picks its own. Prints the rules afterwards, those of the private link with "link:" in front.
param([string]$Script, [string]$Rules, [switch]$Remove)
$global:P = 'C:\Program Files\HomeGuard\HomeGuard.exe'; $global:K = 'C:\Program Files\HomeGuard\resources\link\homeguard-link.exe'; $global:i = 0
$env:ProgramFiles = 'C:\Program Files'
$global:L = [System.Collections.ArrayList]@($Rules -split ';' | Where-Object { $_ } | ForEach-Object { $a = $_ -split '/'; $global:i++
  $prog = $(if (-not $a[3] -or $a[3] -eq 'app') { $global:P.ToLower() } elseif ($a[3] -eq 'link') { '%ProgramFiles%\HomeGuard\resources\link\homeguard-link.exe' } else { $a[3] })
  [pscustomobject]@{ Name = "r$global:i"; DisplayName = "whatever $global:i"; Action = $a[0]; Profile = $a[1]; Protocol = $(if ($a[2]) { $a[2] } else { 'TCP' }); Program = $prog; Direction = 'Inbound'; Enabled = $(if ($a[4]) { 'False' } else { 'True' }) } })
function global:Get-NetFirewallApplicationFilter { foreach ($r in @($global:L)) { [pscustomobject]@{ Program = $r.Program; Of = $r.Name } } }
function global:Get-NetFirewallRule { param([Parameter(ValueFromPipeline)]$Filter) process { $global:L | Where-Object { $_.Name -eq $Filter.Of } } }
function global:Set-NetFirewallRule { param($Name, $Profile) ($global:L | Where-Object { $_.Name -eq $Name }).Profile = "$Profile" }
function global:Remove-NetFirewallRule { param($Name) foreach ($r in @($global:L | Where-Object { $_.Name -eq $Name })) { $global:L.Remove($r) } }
function global:New-NetFirewallRule { param($DisplayName, $Direction, $Action, $Program, $Protocol = 'Any', $LocalPort, $Profile) $global:i++; [void]$global:L.Add([pscustomobject]@{ Name = "r$global:i"; DisplayName = $DisplayName; Action = $Action; Profile = $Profile; Protocol = "$Protocol$($LocalPort -join '+')"; Program = $Program; Direction = $Direction; Enabled = 'True' }) }
& $Script -Program $global:P -Link $global:K -Remove:$Remove
($global:L | ForEach-Object { "$(if ($_.Program -like '*homeguard-link.exe') { 'link:' } elseif ($_.Program -notlike '*HomeGuard.exe') { 'other:' })$($_.Action)/$($_.Profile)/$($_.Protocol)" }) -join ';'
