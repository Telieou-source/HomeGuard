# Run by the Windows installer, with administrator rights. Rules are matched by program path, because Windows picks the names of its own.
# HomeGuard.exe: other devices may reach it on private (home) networks only.
# - Someone who allowed HomeGuard keeps that, on private networks. Blocks beside an allow rule move to public networks, because Windows lets a
#   block win: its own question adds such a pair, and the 0.10.1 installer wrongly moved the block to private networks.
# - Someone who only blocked HomeGuard keeps the block. With no rule at all, the sharing and phone ports are allowed.
# homeguard-link.exe (-Link), the private link: it makes its connections from the inside and needs no way in. Replies always pass.
# - With no rule, it gets one that blocks incoming connections. That also keeps Windows from asking, and its answer from opening public networks.
# - Someone who allowed it keeps that, on private networks only. A block the person chose stays.
# -Remove takes away every incoming rule of both programs (uninstall). Keep this file ASCII, for Windows PowerShell 5.1.
param([Parameter(Mandatory)][string]$Program, [string]$Link, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$filters = @(Get-NetFirewallApplicationFilter)
function Get-Mine([string]$Path) {
  @($filters | Where-Object { [Environment]::ExpandEnvironmentVariables("$($_.Program)") -eq $Path } | Get-NetFirewallRule | Where-Object { "$($_.Direction)" -eq 'Inbound' })
}
# Allowed on private networks only, with any block moved out of the way. Returns what was found.
function Set-HomeOnly([string]$Path) {
  $on = @(Get-Mine $Path | Where-Object { "$($_.Enabled)" -eq 'True' })
  $allow = @($on | Where-Object { "$($_.Action)" -eq 'Allow' }); $block = @($on | Where-Object { "$($_.Action)" -eq 'Block' })
  foreach ($r in $allow) { if ("$($r.Profile)" -ne 'Private') { Set-NetFirewallRule -Name $r.Name -Profile Private } }
  if ($allow.Count) { foreach ($r in $block) { if ("$($r.Profile)" -ne 'Public') { Set-NetFirewallRule -Name $r.Name -Profile Public } } }
  @{ allowed = $allow.Count; blocked = $block.Count; blockedAtHome = @($block | Where-Object { "$($_.Profile)" -match 'Private|Any' }).Count }
}
if ($Remove) {
  foreach ($p in @($Program, $Link)) { if ($p) { foreach ($r in Get-Mine $p) { Remove-NetFirewallRule -Name $r.Name } } }
  exit 0
}
$s = Set-HomeOnly $Program
if (-not $s.allowed -and -not $s.blockedAtHome) {
  New-NetFirewallRule -DisplayName 'HomeGuard' -Direction Inbound -Action Allow -Program $Program -Protocol TCP -LocalPort 47800, 47801 -Profile Private | Out-Null
}
if ($Link) {
  $s = Set-HomeOnly $Link
  $new = @{ DisplayName = 'HomeGuard private link (needs no incoming connections)'; Direction = 'Inbound'; Action = 'Block'; Program = $Link }
  if ($s.allowed) { if (-not $s.blocked) { New-NetFirewallRule @new -Profile Public | Out-Null } }
  elseif (-not $s.blockedAtHome) { New-NetFirewallRule @new -Profile Any | Out-Null }
}
