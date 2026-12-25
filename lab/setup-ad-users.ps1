# CNC 411 lab - run INSIDE the DC01 VM only, in PowerShell (Admin).
# Creates synthetic users, one Kerberoastable service account, and turns on
# the audit events our detector needs. Safe to run more than once.
# All names and passwords below are fake and exist only in this isolated lab.

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

# Safety check: refuse to run anywhere except our lab domain controller.
$domain = Get-ADDomain
if ($domain.DNSRoot -ne 'lab.local' -or $env:COMPUTERNAME -ne 'DC01') {
    throw 'This script only runs on DC01 in lab.local.'
}

# Deliberately weak lab passwords (the attack scenarios need them).
$SprayPassword   = 'CHANGE-ME-spray'
$ServicePassword = 'CHANGE-ME-service'
$WeakUsers       = 'omar.adel', 'mona.samir'

$Users = @(
    'omar.adel', 'mona.samir', 'youssef.nabil', 'salma.hany', 'karim.fathy',
    'nour.ashraf', 'tarek.magdy', 'hana.wael', 'mostafa.reda', 'dina.khaled',
    'amr.sayed', 'laila.hossam', 'sherif.gamal', 'yara.tamer', 'hassan.ali',
    'rana.ehab', 'fady.george', 'mariam.emad', 'ziad.mahmoud', 'farah.ayman'
)

# 1. Organizational unit
$ouPath = "OU=LabUsers,$($domain.DistinguishedName)"
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'LabUsers'")) {
    New-ADOrganizationalUnit -Name 'LabUsers' -Path $domain.DistinguishedName -ProtectedFromAccidentalDeletion $false
}

# 2. Employees: two get the weak password, the rest get random strong ones
foreach ($name in $Users) {
    if (Get-ADUser -Filter "SamAccountName -eq '$name'") { continue }
    if ($WeakUsers -contains $name) { $plain = $SprayPassword }
    else { $plain = 'Aa1!' + [guid]::NewGuid().ToString('N') }
    New-ADUser -Name $name -SamAccountName $name -UserPrincipalName "$name@lab.local" -Path $ouPath `
        -AccountPassword (ConvertTo-SecureString $plain -AsPlainText -Force) `
        -Enabled $true -PasswordNeverExpires $true
}

# 3. Service account with an SPN: the Kerberoasting target (T1558.003)
if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc_sql'")) {
    New-ADUser -Name 'svc_sql' -SamAccountName 'svc_sql' -UserPrincipalName 'svc_sql@lab.local' -Path $ouPath `
        -AccountPassword (ConvertTo-SecureString $ServicePassword -AsPlainText -Force) `
        -Enabled $true -PasswordNeverExpires $true
}
Set-ADUser 'svc_sql' -ServicePrincipalNames @{ Replace = 'MSSQLSvc/sql01.lab.local:1433' }

# 4. Audit policy. GUIDs are used because subcategory names depend on language.
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -Value 1 -Type DWord
$audit = [ordered]@{
    'Logon (4624/4625)'                    = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    'Credential Validation (4776)'         = '{0CCE923F-69AE-11D9-BED3-505054503030}'
    'Kerberos Authentication (4768/4771)'  = '{0CCE9242-69AE-11D9-BED3-505054503030}'
    'Kerberos Service Ticket (4769)'       = '{0CCE9240-69AE-11D9-BED3-505054503030}'
    'User Account Management (4720/4725)'  = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Process Creation (4688)'              = '{0CCE922B-69AE-11D9-BED3-505054503030}'
}
foreach ($item in $audit.GetEnumerator()) {
    auditpol /set /subcategory:"$($item.Value)" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not enable auditing: $($item.Key)" }
}

# 5. Summary
$count = @(Get-ADUser -Filter * -SearchBase $ouPath).Count
$spn = (Get-ADUser 'svc_sql' -Properties ServicePrincipalNames).ServicePrincipalNames -join ', '
Write-Host ''
Write-Host "Accounts in LabUsers : $count (expected 21)"
Write-Host "svc_sql SPN          : $spn"
Write-Host "Audit categories on  : $($audit.Count)"
Write-Host 'DONE' -ForegroundColor Green
