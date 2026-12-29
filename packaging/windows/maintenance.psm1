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

function Get-GatewaySid {
    return Get-RoleSid 'dc24h-webadmin'
}

function Get-RoleSid([string]$Name) {
    try { return [Security.Principal.NTAccount]::new("NT SERVICE\$Name").Translate([Security.Principal.SecurityIdentifier]).Value }
    catch [Security.Principal.IdentityNotMappedException] { return '' }
}

function Assert-PrivateEntry($Item, [string[]]$Trusted, [string[]]$GatewayTraversalSid) {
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
        $allowedTraversal = [int]([Security.AccessControl.FileSystemRights]'Traverse,ReadAttributes,Synchronize')
        if ($GatewayTraversalSid -and $Item.PSIsContainer -and $ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed -and
            $ace.SecurityIdentifier.Value -in $GatewayTraversalSid -and $ace.AceFlags -eq 'None' -and
            ($ace.AccessMask -band (-bnot $allowedTraversal)) -eq 0) { continue }
        if ($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
            $ace.SecurityIdentifier.Value -notin $Trusted) {
            throw "Unexpected ACL for $($Item.FullName)"
        }
    }
}

function New-PrivateDirectory([string]$Path, [string[]]$Readers = @()) {
    $adminSid = 'S-1-5-32-544'
    $systemSid = 'S-1-5-18'
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($adminSid))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $systemSid, $adminSid) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    foreach ($sid in $Readers) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $acl)
    $trusted = @($adminSid, $systemSid, [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) + $Readers
    Assert-PrivateEntry (Get-PlainPath $Path) $trusted
}

function Set-RoleFileAcl([string]$Path, [string[]]$Readers = @()) {
    $administrators = 'S-1-5-32-544'
    $system = 'S-1-5-18'
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($administrators))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $administrators, $system) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'Allow'))
    }
    foreach ($sid in $Readers) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'Read', 'Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    Assert-PrivateEntry (Get-PlainPath $Path) (@($administrators, $system) + $Readers)
}

function New-RoleToken([string]$Path, [string[]]$Readers) {
    if (Test-Path -LiteralPath $Path) { throw 'Refusing to overwrite an existing role token' }
    [IO.File]::WriteAllText($Path, [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
    Set-RoleFileAcl $Path $Readers
}

function Set-PublicationAcl([string]$Path, [string]$AccessSddl) {
    # Carry the effective file ACL across same-volume publication. The staged
    # file lives under an administrator-only directory with different inheritance.
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($AccessSddl)
    if ($null -eq $descriptor.DiscretionaryAcl) { throw 'Expected a private file ACL' }
    $protected = [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
    $autoInherit = [Security.AccessControl.ControlFlags]'DiscretionaryAclAutoInheritRequired,DiscretionaryAclAutoInherited'
    $descriptor.SetFlags(($descriptor.ControlFlags -bor $protected) -band (-bnot $autoInherit))
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        $ace.AceFlags = $ace.AceFlags -band (-bnot [Security.AccessControl.AceFlags]::Inherited)
    }
    $access = [Security.AccessControl.AccessControlSections]::Access
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($descriptor.GetSddlForm($access), $access)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Grant-RoleTraversal([string]$Path, [string]$Sid) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($Sid), 'Traverse,ReadAttributes', 'None', 'None', 'Allow'))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Read-Metadata([string]$Path) {
    $entry = Get-PlainPath $Path
    if ($entry.PSIsContainer -or $entry.Length -gt 4194304) { throw 'Invalid backup metadata file' }
    try { $metadata = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable }
    catch { throw 'Invalid or unreadable private JSON file' }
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

function Read-MaintenanceDatabase([string]$Path) {
    $section = ''
    $database = [ordered]@{}
    foreach ($line in Get-Content -LiteralPath $Path -Encoding utf8) {
        $content = $line.Trim()
        if (!$content -or $content.StartsWith('#') -or $content.StartsWith(';')) { continue }
        if ($content -cmatch '^\[\s*([a-z0-9_]+)\s*\]$') {
            $section = $Matches[1]
            if ($section -cnotin 'database', 'api') { throw 'Use only [database] and [api] sections in the maintenance template' }
            continue
        }
        if ($content -cnotmatch '^([a-z0-9_]+)\s*=\s*(.*)$') { throw 'Invalid maintenance INI template entry' }
        $key, $value = $Matches[1], $Matches[2].TrimEnd()
        if ($section -ceq 'api' -and $key -cin 'enabled', 'token_file') { continue }
        if ($section -cne 'database' -or $key -cnotin 'enabled', 'host', 'port', 'name', 'user', 'password_file',
            'timeout', 'connect_timeout', 'read_timeout', 'write_timeout' -or $database.Contains($key)) {
            throw 'Unexpected or duplicate entry in the maintenance database template'
        }
        $database[$key] = $value
    }
    if ($database['enabled'] -cne 'on' -or $database['host'] -cne '127.0.0.1' -or
        $database['name'] -cnotmatch '^[A-Za-z0-9_]{1,64}$' -or !$database['name'] -or
        $database['user'] -cnotmatch '^[A-Za-z0-9_]{1,128}$' -or !$database['user']) {
        throw 'Configure an enabled local MariaDB database and account in the maintenance template'
    }
    if (!$database.Contains('port')) { $database['port'] = '3306' }
    if ($database['port'] -notmatch '^[0-9]{1,5}$' -or [int]$database['port'] -lt 1 -or [int]$database['port'] -gt 65535) {
        throw 'Invalid MariaDB port'
    }
    $database['password_file'] = 'database.password'
    return $database
}

function Assert-Stage4Database($Hub, $Authority, $Gateway) {
    $gatewayPort = $Gateway['port'] ?? 3306L
    if ($Hub -isnot [Collections.IDictionary] -or !$Hub['name'] -or !$Hub['user'] -or
        $Hub['name'] -cne $Authority['name'] -or $Hub['name'] -cne $Gateway['database'] -or
        ($Hub['port'] ?? 3306L) -ne [int]$Authority['port'] -or $gatewayPort -isnot [long] -or
        $gatewayPort -ne [int]$Authority['port'] -or $Gateway['host'] -cne '127.0.0.1' -or
        !$Gateway['user'] -or @($Hub['user'], $Authority['user'], $Gateway['user'] | Sort-Object -Unique).Count -ne 3) {
        throw 'Hub, Stage IV authority and gateway must share the local MariaDB schema and port with distinct SQL users'
    }
}

Export-ModuleMember -Function Get-PlainPath, Assert-LocalPath, Assert-PrivateEntry, New-PrivateDirectory, Read-Metadata, Copy-Bytes,
    Get-Hash, Get-StateFile, Get-GatewaySid, Get-RoleSid, Set-RoleFileAcl, New-RoleToken, Set-PublicationAcl, Grant-RoleTraversal,
    Read-MaintenanceDatabase, Assert-Stage4Database
