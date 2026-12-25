# CNC 411 lab - run on the Windows host. Turns on the network sensors in linux01.
# You type ahmed's password twice: once for SSH and once for sudo.
$ErrorActionPreference = 'Stop'
$text = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'setup-sensors.sh')).Replace("`r", '')
$packed = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
# Traffic between this computer and DC01, so the sensor has something to look for.
$ping = Start-Process ping -ArgumentList '-n 300 192.168.88.10' -WindowStyle Hidden -PassThru
try {
    ssh -t ahmed@192.168.88.20 "echo $packed | base64 -d > /tmp/setup-sensors.sh && sudo bash /tmp/setup-sensors.sh; rm -f /tmp/setup-sensors.sh"
}
finally { Stop-Process -Id $ping.Id -ErrorAction SilentlyContinue }
