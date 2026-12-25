# CNC 411 lab - run on the Windows host. Prepares linux01 for the Linux attack story.
# Makes an SSH key for the dashboard, then runs setup-linux01.sh inside linux01.
# You type ahmed's password twice: once for SSH and once for sudo.
$ErrorActionPreference = 'Stop'
$key = Join-Path $HOME '.ssh\blueteam_linux01'
if (-not (Test-Path $key)) {
    ssh-keygen -q -t ed25519 -f $key -N '""' -C blueteam
    if ($LASTEXITCODE -ne 0) { throw 'The SSH key was not created.' }
}
$public = ((Get-Content "$key.pub") -split ' ')[0..1] -join ' '
$text = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'setup-linux01.sh')).Replace("`r", '')
$packed = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
ssh -t ahmed@192.168.88.20 "echo $packed | base64 -d > /tmp/setup-linux01.sh && sudo bash /tmp/setup-linux01.sh '$public'; rm -f /tmp/setup-linux01.sh"
if ($LASTEXITCODE -ne 0) { throw 'The connection to linux01 failed.' }
Write-Host 'Testing the key, no password needed:'
ssh -i $key -o BatchMode=yes -o IdentitiesOnly=yes blueteam@192.168.88.20 status
