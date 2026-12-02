<#
Domain controller auditing for the Active Directory Attacks rules (202100-202105). Run on a
domain controller as a domain admin. Without -Apply it only shows what it would change.

    .\dc_audit_policy.ps1          # show the current settings and what would change
    .\dc_audit_policy.ps1 -Apply   # change them

What it turns on, all "Success" only:
  - Kerberos Service Ticket Operations (4769): Kerberoasting shows as RC4 service tickets.
  - Kerberos Authentication Service (4768): AS-REP roasting shows as tickets without
    pre-authentication.
  - Directory Service Access (4662), plus an audit entry on the domain root for the three
    replication rights only: DCSync shows as replication by something that isn't a DC.

Storage: the Wazuh rules (202100-ad_kerberos_dcsync.xml) keep everything but the suspicious
events out of the Wazuh index, and take ordinary 4769s, which stock Wazuh stores at level 3,
back out.

On a production domain, set the same audit subcategories in the Default Domain Controllers
Policy GPO instead (Advanced Audit Policy Configuration): a GPO overrides what auditpol sets
here. The domain-root audit entry is the same either way.

Created by SOCFortress. https://www.socfortress.co info@socfortress.co
#>
#Requires -RunAsAdministrator
param([switch]$Apply)
$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

$subcategories = @(
    "Kerberos Service Ticket Operations",
    "Kerberos Authentication Service",
    "Directory Service Access"
)
$replication = @{
    "Replicating Directory Changes"                  = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
    "Replicating Directory Changes All"              = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
    "Replicating Directory Changes In Filtered Set"  = "89e95b76-444d-4c62-991a-0facbeda640c"
}

$needed = $false
Write-Host "Audit policy on $env:COMPUTERNAME"
foreach ($name in $subcategories) {
    $line = (auditpol /get /subcategory:"$name" /r | ConvertFrom-Csv) | Select-Object -First 1
    $now = $line."Inclusion Setting"
    $ok = $now -match "Success"
    Write-Host ("  {0,-38} {1}{2}" -f $name, $now, $(if ($ok) { "" } else { "  -> Success" }))
    if (-not $ok) { $needed = $true }
    if (-not $ok -and $Apply) { auditpol /set /subcategory:"$name" /success:enable | Out-Null }
}

$domain = (Get-ADDomain).DistinguishedName
$path = "AD:$domain"
$acl = Get-Acl -Path $path -Audit
$everyone = [Security.Principal.SecurityIdentifier]"S-1-1-0"
Write-Host "Audit entries on $domain for the replication rights"
$changed = $false
foreach ($right in $replication.GetEnumerator()) {
    $guid = [guid]$right.Value
    $present = $acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.ObjectType -eq $guid -and $_.AuditFlags -band [Security.AccessControl.AuditFlags]::Success }
    Write-Host ("  {0,-46} {1}" -f $right.Key, $(if ($present) { "audited" } else { "not audited  -> add (Everyone, Success)" }))
    if (-not $present) {
        $acl.AddAuditRule([DirectoryServices.ActiveDirectoryAuditRule]::new(
            $everyone, [DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
            [Security.AccessControl.AuditFlags]::Success, $guid,
            [DirectoryServices.ActiveDirectorySecurityInheritance]::None))
        $changed = $true
    }
}
if ($changed -and $Apply) { Set-Acl -Path $path -AclObject $acl }

if ($changed) { $needed = $true }
if (-not $needed) { Write-Host "Everything is already in place. Nothing to change." }
elseif ($Apply) { Write-Host "Done. auditpol changes apply at once; a GPO may override them at the next refresh." }
else { Write-Host "Nothing changed. Run again with -Apply to make these changes." }
