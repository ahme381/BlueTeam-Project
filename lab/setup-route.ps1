# CNC 411 lab - run on the Windows host. You type ahmed's password twice: for SSH and for sudo.
$text = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'setup-route.sh')).Replace("`r", '')
$packed = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
ssh -t ahmed@192.168.88.20 "echo $packed | base64 -d > /tmp/setup-route.sh && sudo bash /tmp/setup-route.sh; rm -f /tmp/setup-route.sh"
