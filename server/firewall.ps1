# Run by the Windows installer, with administrator rights. Lets other devices reach HomeGuard on private (home) networks only.
# - Someone who allowed HomeGuard keeps that, on private networks. Blocks beside an allow rule move to public networks, because Windows lets a
#   block win: its own question adds such a pair, and the 0.10.1 installer wrongly moved the block to private networks.
# - Someone who only blocked HomeGuard keeps the block. With no rule at all, the sharing and phone ports are allowed.
param([Parameter(Mandatory)][string]$Program)
$ErrorActionPreference = 'Stop'
$name = 'HomeGuard'
$mine = @(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Where-Object {
  "$($_.Direction)" -eq 'Inbound' -and "$($_.Enabled)" -eq 'True' -and
  [Environment]::ExpandEnvironmentVariables("$(($_ | Get-NetFirewallApplicationFilter).Program)") -eq $Program })
$allow = @($mine | Where-Object { "$($_.Action)" -eq 'Allow' })
$block = @($mine | Where-Object { "$($_.Action)" -eq 'Block' })
foreach ($r in $allow) { if ("$($r.Profile)" -ne 'Private') { Set-NetFirewallRule -Name $r.Name -Profile Private } }
if ($allow.Count) { foreach ($r in $block) { if ("$($r.Profile)" -ne 'Public') { Set-NetFirewallRule -Name $r.Name -Profile Public } } }
elseif (-not @($block | Where-Object { "$($_.Profile)" -match 'Private|Any' }).Count) {
  New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Program $Program -Protocol TCP -LocalPort 47800, 47801 -Profile Private | Out-Null
}
