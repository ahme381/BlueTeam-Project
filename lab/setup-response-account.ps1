# CNC 411 lab - run INSIDE the DC01 VM only, in PowerShell (Admin).
# Creates the account our dashboard uses to disable and enable lab users.
# It can change one setting (userAccountControl) and only inside OU=LabUsers.
# You choose its password here. It is not written to any file.
# Safe to run more than once: running it again sets a new password.

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domain = Get-ADDomain
if ($domain.DNSRoot -ne 'lab.local' -or $env:COMPUTERNAME -ne 'DC01') {
    throw 'This script only runs on DC01 in lab.local.'
}
$name = 'svc_blueteam'
$ou = "OU=LabUsers,$($domain.DistinguishedName)"
Get-ADOrganizationalUnit $ou | Out-Null

Write-Host "Choose a password for $name (12+ characters: capital, small, number, symbol)."
$first = Read-Host 'Password' -AsSecureString
$second = Read-Host 'Same password again' -AsSecureString
$a = (New-Object Net.NetworkCredential('', $first)).Password
$b = (New-Object Net.NetworkCredential('', $second)).Password
if ($a -cne $b) { throw 'The two passwords are different. Run the script again.' }
if ($a.Length -lt 12) { throw 'The password is shorter than 12 characters. Run the script again.' }

# Created outside LabUsers, so it cannot change itself.
if (Get-ADUser -Filter "SamAccountName -eq '$name'") {
    Set-ADAccountPassword $name -Reset -NewPassword $first
}
else {
    New-ADUser -Name $name -SamAccountName $name -UserPrincipalName "$name@lab.local" `
        -Description 'Blue Team response account' -AccountPassword $first -Enabled $true
}

# RP/WP = read and write this one property, on user objects below the OU.
dsacls $ou /I:S /G "$($domain.NetBIOSName)\${name}:RPWP;userAccountControl;user" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not give the account its permission.' }

$rules = @((Get-Acl "AD:\$ou").Access | Where-Object { $_.IdentityReference -like "*\$name" })
Write-Host ''
Write-Host "Account     : $name, enabled: $((Get-ADUser $name).Enabled)"
Write-Host "Permissions : $($rules.Count) rule on LabUsers: $($rules.ActiveDirectoryRights -join ' | ')"
if ($rules.Count -lt 1) { throw 'The permission was not found.' }
Write-Host 'DONE' -ForegroundColor Green
