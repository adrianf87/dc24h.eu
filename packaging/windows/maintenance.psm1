#requires -Version 7.4
Set-StrictMode -Version Latest

function Get-PlainPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    $link = $item.PSObject.Properties['LinkType']
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($link -and $link.Value)) {
        throw "Unexpected link or reparse point at $Path"
    }
    return $item
}

function Assert-LocalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.IndexOf(':', 2) -ge 0 -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Use an ordinary absolute path on a fixed local drive'
    }
    for ($parent = $Path; $parent; $parent = [IO.Path]::GetDirectoryName($parent)) {
        $null = Get-PlainPath $parent
    }
}

function Assert-PrivateEntry($Item, [string[]]$Trusted) {
    $acl = Get-Acl -LiteralPath $Item.FullName
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $Trusted) {
        throw "Unexpected owner for $($Item.FullName)"
    }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $descriptor.DiscretionaryAcl -or !$descriptor.DiscretionaryAcl.Count) {
        throw "Missing private ACL for $($Item.FullName)"
    }
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessDenied) { continue }
        if ($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
            $ace.SecurityIdentifier.Value -notin $Trusted) {
            throw "Unexpected ACL for $($Item.FullName)"
        }
    }
}

function New-PrivateDirectory([string]$Path) {
    $adminSid = 'S-1-5-32-544'
    $systemSid = 'S-1-5-18'
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($adminSid))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $systemSid, $adminSid) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $acl)
    Assert-PrivateEntry (Get-PlainPath $Path) @($adminSid, $systemSid, [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}

function Read-Metadata([string]$Path) {
    $entry = Get-PlainPath $Path
    if ($entry.PSIsContainer -or $entry.Length -gt 4194304) { throw 'Invalid backup metadata file' }
    $metadata = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable
    if ($metadata -isnot [Collections.IDictionary]) { throw 'Expected a JSON object' }
    return $metadata
}

function Copy-Bytes([string]$Source, [string]$Destination) {
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Destination))
    $reader = [IO.File]::Open($Source, 'Open', 'Read', 'Read')
    try {
        $writer = [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
        try { $reader.CopyTo($writer); $writer.Flush($true) }
        finally { $writer.Dispose() }
    } finally { $reader.Dispose() }
}

function Get-Hash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Get-StateFile([string]$Root, $Value, [switch]$AllowMissing, [string]$Base = $Root, [switch]$Directory) {
    if ($Value -isnot [string] -or !$Value -or [IO.Path]::IsPathRooted($Value) -or $Value.Contains(':')) {
        throw 'Use relative paths within ProgramData for all backup-managed configuration files'
    }
    $file = [IO.Path]::GetFullPath($Value, $Base)
    if (!$file.StartsWith("$Root\", [StringComparison]::OrdinalIgnoreCase) -and !($Directory -and $file -eq $Root)) {
        throw 'A configured file is outside the managed state directory'
    }
    if ((!$AllowMissing -or (Test-Path -LiteralPath $file)) -and (Get-PlainPath $file).PSIsContainer -ne $Directory.IsPresent) {
        throw 'Unexpected file type for a configured state path'
    }
    return $file
}

Export-ModuleMember -Function Get-PlainPath, Assert-LocalPath, Assert-PrivateEntry, New-PrivateDirectory, Read-Metadata, Copy-Bytes, Get-Hash, Get-StateFile
