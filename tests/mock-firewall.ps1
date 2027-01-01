# Runs firewall.ps1 against a made-up rule list: "Action/Profile[/Protocol[/Program]]", separated by ";". Prints the rules afterwards.
param([string]$Script, [string]$Rules)
$global:P = 'C:\Program Files\HomeGuard\HomeGuard.exe'; $global:i = 0
$global:L = [System.Collections.ArrayList]@($Rules -split ';' | Where-Object { $_ } | ForEach-Object { $a = $_ -split '/'; $global:i++; [pscustomobject]@{ Name = "r$global:i"; Action = $a[0]; Profile = $a[1]; Protocol = $(if ($a[2]) { $a[2] } else { 'TCP' }); Program = $(if ($a[3]) { $a[3] } else { $global:P.ToLower() }); Direction = 'Inbound'; Enabled = 'True' } })
function global:Get-NetFirewallRule { param($DisplayName, $ErrorAction) $global:L }
function global:Get-NetFirewallApplicationFilter { param([Parameter(ValueFromPipeline)]$R) process { [pscustomobject]@{ Program = $R.Program } } }
function global:Set-NetFirewallRule { param($Name, $Profile) ($global:L | Where-Object { $_.Name -eq $Name }).Profile = "$Profile" }
function global:New-NetFirewallRule { param($DisplayName, $Direction, $Action, $Program, $Protocol, $LocalPort, $Profile) [void]$global:L.Add([pscustomobject]@{ Name = 'new'; Action = $Action; Profile = $Profile; Protocol = "$Protocol$($LocalPort -join '+')"; Program = $Program }) }
& $Script -Program $global:P
($global:L | ForEach-Object { "$($_.Action)/$($_.Profile)/$($_.Protocol)" }) -join ';'
