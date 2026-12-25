# Creates the OPNsense firewall VM for VMware Workstation 16. Runs on the Windows host.
# It never overwrites an existing VM, and it does not start the VM.
#   Card 1 (em0, LAN): VMnet8, 192.168.88.0/24, the servers. Starts disconnected, because the
#                      fresh system hands out addresses until its own address is set.
#   Card 2 (em1, WAN): VMnet1, 192.168.116.0/24, the attacker.
$ErrorActionPreference = 'Stop'
$vmDir = 'D:\VMs\OPNsense'
$iso   = 'D:\VMs\ISO\OPNsense-26.7-dvd-amd64.iso'
$ws    = 'C:\Program Files (x86)\VMware\VMware Workstation'

if (Test-Path -LiteralPath $vmDir) { throw "$vmDir already exists." }
if (-not (Test-Path -LiteralPath $iso)) { throw "Missing ISO: $iso" }
New-Item -ItemType Directory $vmDir | Out-Null

& "$ws\vmware-vdiskmanager.exe" -c -s 16GB -a lsilogic -t 0 "$vmDir\OPNsense.vmdk" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not create the virtual disk.' }

@"
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "OPNsense (firewall)"
guestOS = "freebsd12-64"
memsize = "3072"
numvcpus = "2"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
vmci0.present = "TRUE"
scsi0.present = "TRUE"
scsi0.virtualDev = "lsilogic"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "OPNsense.vmdk"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "cdrom-image"
sata0:0.fileName = "$iso"
ethernet0.present = "TRUE"
ethernet0.virtualDev = "e1000"
ethernet0.connectionType = "nat"
ethernet0.startConnected = "FALSE"
ethernet0.addressType = "generated"
ethernet1.present = "TRUE"
ethernet1.virtualDev = "e1000"
ethernet1.connectionType = "hostonly"
ethernet1.addressType = "generated"
floppy0.present = "FALSE"
"@ | ForEach-Object { [IO.File]::WriteAllText("$vmDir\OPNsense.vmx", $_, (New-Object Text.UTF8Encoding($false))) }

Get-ChildItem -LiteralPath $vmDir | Select-Object Name, Length