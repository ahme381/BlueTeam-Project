# Creates the LINUX01 VM (Ubuntu Server 24.04) for VMware Workstation 16.
# Runs on the Windows host. It never overwrites an existing VM.
$ErrorActionPreference = 'Stop'
$vmDir   = 'D:\VMs\Ubuntu-Target'
$iso     = 'D:\VMs\ISO\ubuntu-24.04.5-live-server-amd64.iso'
$seedDir = Join-Path $PSScriptRoot 'ubuntu-seed'
$ws      = 'C:\Program Files (x86)\VMware\VMware Workstation'

if (Test-Path -LiteralPath $vmDir) { throw "$vmDir already exists." }
if (-not (Test-Path -LiteralPath $iso)) { throw "Missing ISO: $iso" }
New-Item -ItemType Directory $vmDir | Out-Null

# 1. Seed ISO labelled CIDATA: the Ubuntu installer reads its settings from it
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class IsoWriter {
    public static void Save(object source, string path, int blockSize, int totalBlocks) {
        IStream input = (IStream)source;
        byte[] buffer = new byte[blockSize];
        IntPtr readPtr = Marshal.AllocHGlobal(4);
        try {
            using (FileStream output = File.Create(path)) {
                for (int i = 0; i < totalBlocks; i++) {
                    input.Read(buffer, blockSize, readPtr);
                    output.Write(buffer, 0, Marshal.ReadInt32(readPtr));
                }
            }
        } finally { Marshal.FreeHGlobal(readPtr); }
    }
}
'@
$image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$image.FileSystemsToCreate = 3   # ISO9660 + Joliet
$image.VolumeName = 'CIDATA'
$image.Root.AddTree($seedDir, $false)
$result = $image.CreateResultImage()
[IsoWriter]::Save($result.ImageStream, "$vmDir\seed.iso", $result.BlockSize, $result.TotalBlocks)

# 2. Growable 25 GB disk
& "$ws\vmware-vdiskmanager.exe" -c -s 25GB -a lsilogic -t 1 "$vmDir\Ubuntu-Target.vmdk" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not create the virtual disk.' }

# 3. VM settings
@"
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "19"
displayName = "Ubuntu-Target (LINUX01)"
guestOS = "ubuntu-64"
memsize = "2048"
numvcpus = "1"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
vmci0.present = "TRUE"
scsi0.present = "TRUE"
scsi0.virtualDev = "lsilogic"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "Ubuntu-Target.vmdk"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "cdrom-image"
sata0:0.fileName = "$iso"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "seed.iso"
ethernet0.present = "TRUE"
ethernet0.virtualDev = "e1000"
ethernet0.connectionType = "nat"
ethernet0.addressType = "generated"
usb.present = "TRUE"
floppy0.present = "FALSE"
"@ | ForEach-Object { [IO.File]::WriteAllText("$vmDir\Ubuntu-Target.vmx", $_, (New-Object Text.UTF8Encoding($false))) }

Get-ChildItem -LiteralPath $vmDir | Select-Object Name, Length
