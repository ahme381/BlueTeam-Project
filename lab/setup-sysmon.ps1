# Installs Sysmon on DC01 and tells the Wazuh agent to read its log.
# Run on DC01 only, in PowerShell as Administrator. Safe to run again.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    if ($env:COMPUTERNAME -ne 'DC01') { throw 'Run this on DC01 only.' }
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'

    # 1. Download Sysmon (Microsoft) and the common SwiftOnSecurity settings
    $dir = 'C:\LabSetup\Sysmon'
    New-Item -ItemType Directory -Force $dir | Out-Null
    Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile "$dir\Sysmon.zip" -UseBasicParsing
    Expand-Archive "$dir\Sysmon.zip" $dir -Force
    Invoke-WebRequest 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' -OutFile "$dir\config.xml" -UseBasicParsing

    # 2. Only run it if Microsoft signed it
    $exe = "$dir\Sysmon64.exe"
    $sig = Get-AuthenticodeSignature $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'Sysmon signature check failed.' }

    # 3. Install, or refresh the settings if it is already installed
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
        $p = Start-Process $exe -ArgumentList '-c', "$dir\config.xml" -Wait -PassThru -NoNewWindow
    } else {
        $p = Start-Process $exe -ArgumentList '-accepteula', '-i', "$dir\config.xml" -Wait -PassThru -NoNewWindow
    }
    if ($p.ExitCode -ne 0) { throw "Sysmon returned exit code $($p.ExitCode)." }

    # 4. Add the Sysmon log to the Wazuh agent, once, after a backup
    $conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
    if ((Get-Content $conf -Raw) -notmatch 'Microsoft-Windows-Sysmon/Operational') {
        Copy-Item $conf "$conf.before-sysmon" -Force
        $block = "`r`n<ossec_config>`r`n  <localfile>`r`n    <location>Microsoft-Windows-Sysmon/Operational</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n</ossec_config>`r`n"
        [IO.File]::AppendAllText($conf, $block)
    }
    Restart-Service WazuhSvc
    Start-Sleep 5

    # 5. Result
    Get-Service Sysmon64, WazuhSvc | Format-Table Name, Status -AutoSize
    $n = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20 -ErrorAction SilentlyContinue).Count
    "Sysmon events found: $n"
    'DONE'
}
