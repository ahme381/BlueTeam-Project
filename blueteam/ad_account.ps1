# Disables or enables one Active Directory account. Called by active_directory.py.
# Reads JSON from standard input, so the password never appears in a command line.
$ErrorActionPreference = 'Stop'
try {
    $job = [Console]::In.ReadToEnd() | ConvertFrom-Json

    # Secure + Signing + Sealing: the login and the change are encrypted on the network.
    $flags = [DirectoryServices.AuthenticationTypes]'Secure, Signing, Sealing, ServerBind'
    $ou = New-Object DirectoryServices.DirectoryEntry("LDAP://$($job.server)/$($job.ou)", $job.user, $job.password, $flags)

    # Searching only inside this OU means other accounts cannot be found, or changed.
    $search = New-Object DirectoryServices.DirectorySearcher($ou, "(&(objectCategory=person)(sAMAccountName=$($job.account)))")
    $found = @($search.FindAll())
    if ($found.Count -ne 1) { throw "$($job.account) was not found among the lab accounts." }

    $account = $found[0].GetDirectoryEntry()
    $before = [int]$account.Properties['userAccountControl'].Value
    if ($job.enable) { $after = $before -band (-bnot 2) } else { $after = $before -bor 2 }   # 2 = disabled
    if ($after -ne $before) {
        $account.Properties['userAccountControl'].Value = $after
        $account.CommitChanges()
    }

    # Read it back from the server instead of assuming it worked.
    $account.RefreshCache()
    $disabled = ([int]$account.Properties['userAccountControl'].Value -band 2) -ne 0
    if ($disabled -eq [bool]$job.enable) { throw 'The server did not keep the change.' }
    @{ ok = $true; changed = ($after -ne $before) } | ConvertTo-Json -Compress
}
catch {
    $error_ = $_.Exception
    while ($error_.InnerException) { $error_ = $error_.InnerException }
    @{ ok = $false; error = $error_.Message.Trim() } | ConvertTo-Json -Compress
}
