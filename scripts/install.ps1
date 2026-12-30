<#
.SYNOPSIS
Installs or removes ZenTree (ztree / zwt) for the current user on Windows (Windows 7 SP1 through Windows 11, x86_64 and ARM64).

.DESCRIPTION
Works in Windows PowerShell 2.0/3.0/5.1 and PowerShell 7+, and never needs administrator rights.

  irm https://raw.githubusercontent.com/PedroACFerreira/ZenTree/main/scripts/install.ps1 | iex
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/PedroACFerreira/ZenTree/main/scripts/install.ps1))) -Mode auto
#>
[CmdletBinding()]
param(
    [ValidateSet('ztree-only', 'side-by-side', 'standalone', 'auto')]
    [string]$Mode = 'ztree-only',
    [string]$Prefix = '',
    [string]$Version = '',
    [switch]$Native,
    [switch]$NoPath,
    [switch]$NoAutoUpdate,
    [switch]$Uninstall,
    [switch]$DryRun
)

& {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $RepoSlug = 'PedroACFerreira/ZenTree'
    $Latin1 = [Text.Encoding]::GetEncoding(28591)

    function Write-Step([string]$Text) {
        if ($DryRun) { Write-Host "[dry-run] $Text" } else { Write-Host "  -> $Text" }
    }

    function Resolve-Prefix([string]$Raw) {
        if ($Raw -match '[;"<>|*?\x00-\x1f]' -or $Raw -notmatch '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])') {
            throw "invalid -Prefix '$Raw' (expected an absolute folder such as C:\Tools\bin)"
        }
        $full = [IO.Path]::GetFullPath($Raw).TrimEnd('\')
        if ($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) {
            throw "refusing -Prefix '$Raw' (it is the root of a drive)"
        }
        if (Test-Path -LiteralPath $full -PathType Leaf) { throw "-Prefix '$full' is a file" }
        $full
    }

    function Test-Exists([string]$Path) {
        try { $null = [IO.File]::GetAttributes($Path); $true } catch { $false }
    }

    function Test-Link([string]$Path) {
        (Test-Exists $Path) -and
            [bool]([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)
    }

    function Remove-Quietly([string]$Path) {
        try { [IO.File]::Delete($Path) } catch {}
    }

    function Move-IntoPlace([string]$New, [string]$Dest) {
        if (Test-Link $Dest) { [IO.File]::Delete($Dest) }
        if (-not (Test-Exists $Dest)) { [IO.File]::Move($New, $Dest); return }
        $old = Join-Path (Split-Path -Parent $Dest) ('.ztree-old-' + [guid]::NewGuid().ToString('N'))
        try {
            [IO.File]::Replace($New, $Dest, $old, $true)
        } catch {
            [IO.File]::Move($Dest, $old)
            try {
                [IO.File]::Move($New, $Dest)
            } catch {
                try { [IO.File]::Move($old, $Dest) } catch {}
                throw
            }
        }
        Remove-Quietly $old
    }

    function Test-Managed([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
        $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            if ($stream.Length -lt 64 -or $stream.Length -gt 134217728) { return $false }
            if ($stream.ReadByte() -ne 0x4d -or $stream.ReadByte() -ne 0x5a) { return $false }
            $stream.Position = 0
            $buf = New-Object byte[] 65536
            $marker = ('ZTREE_SELF_' + '8E2B9')
            $prev = ''
            while ($true) {
                $n = $stream.Read($buf, 0, $buf.Length)
                if ($n -le 0) { break }
                $chunk = $prev + $Latin1.GetString($buf, 0, $n)
                if ($chunk.IndexOf($marker, [StringComparison]::Ordinal) -ge 0) { return $true }
                if ($chunk.Length -gt 32) { $prev = $chunk.Substring($chunk.Length - 32) } else { $prev = $chunk }
            }
            return $false
        } finally {
            $stream.Dispose()
        }
    }

    function Install-Binary([string]$Source, [string]$Name) {
        $dest = Join-Path $Prefix "$Name.exe"
        if (Test-Path -LiteralPath $dest -PathType Container) { throw "'$dest' is a folder; refusing to replace it" }
        Write-Step "install $dest"
        if ($DryRun) { return }
        $new = Join-Path $Prefix ('.ztree-new-' + [guid]::NewGuid().ToString('N'))
        try {
            [IO.File]::Copy($Source, $new, $true)
            if (Get-Command Unblock-File -ErrorAction SilentlyContinue) {
                Unblock-File -LiteralPath $new -ErrorAction SilentlyContinue
            }
            Move-IntoPlace $new $dest
        } catch {
            Remove-Quietly $new
            throw
        }
    }

    function Get-PathKey([string]$Folder) {
        [Environment]::ExpandEnvironmentVariables($Folder).Trim().Trim('"').Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    }

    function Test-InPath([string]$Path) {
        $want = Get-PathKey $Prefix
        [bool](@($Path.Split(';') | Where-Object { $_ -and (Get-PathKey $_) -eq $want }).Count)
    }

    function Edit-UserPath([bool]$Add) {
        $key = if ($DryRun) {
            [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
        } else {
            [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        }
        try {
            $path = if ($key) { [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames') } else { '' }
            if ((Test-InPath $path) -eq $Add) { return $false }
            if ($Add) {
                Write-Step "prepend $Prefix to your user PATH"
                $path = (@($Prefix) + @($path) | Where-Object { $_ }) -join ';'
            } else {
                Write-Step "remove $Prefix from your user PATH"
                $gone = Get-PathKey $Prefix
                $path = @($path.Split(';') | Where-Object { (Get-PathKey $_) -ne $gone }) -join ';'
            }
            if ($DryRun) { return $false }
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
            $key.SetValue('Path', $path, $kind)
        } finally {
            if ($key) { $key.Dispose() }
        }
        $true
    }

    function Get-Target {
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        $machine = Get-ItemProperty -LiteralPath $key -Name PROCESSOR_ARCHITECTURE -ErrorAction SilentlyContinue
        if ($machine) { $arch = $machine.PROCESSOR_ARCHITECTURE }
        switch ($arch) {
            'AMD64' { 'x86_64-pc-windows-msvc' }
            'ARM64' { 'aarch64-pc-windows-msvc' }
            default { throw "there is no ZenTree prebuilt release for processor architecture '$arch'" }
        }
    }

    function Test-Checkout([string]$Folder) {
        $toml = Join-Path $Folder 'Cargo.toml'
        (Test-Path -LiteralPath $toml -PathType Leaf) -and
            [bool](Select-String -LiteralPath $toml -Pattern '^name = "zentree"$' -Quiet)
    }

    function Build-Checkout([string]$Root) {
        if (-not (Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue)) {
            if (-not $DryRun) { throw 'cargo was not found. Install Rust 1.89+ from https://rustup.rs, or pass -Version latest to download a release.' }
        }
        $prevFlags = $env:RUSTFLAGS
        Push-Location -LiteralPath $Root
        try {
            if ($Native) {
                if ($prevFlags) { $env:RUSTFLAGS = "$prevFlags -C target-cpu=native" }
                else { $env:RUSTFLAGS = '-C target-cpu=native' }
            }
            $args = @('build', '--release')
            if (Test-Path -LiteralPath (Join-Path $Root 'Cargo.lock')) { $args += '--locked' }
            Write-Step ("cargo " + ($args -join ' '))
            if (-not $DryRun) {
                & cargo @args | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "cargo failed with exit code $LASTEXITCODE" }
            }
            $out = @($env:CARGO_TARGET_DIR, $env:CARGO_BUILD_TARGET_DIR, 'target' | Where-Object { $_ })[0]
            if (-not [IO.Path]::IsPathRooted($out)) { $out = Join-Path $Root $out }
            if ($env:CARGO_BUILD_TARGET) { $out = Join-Path $out $env:CARGO_BUILD_TARGET }
            Join-Path $out 'release'
        } finally {
            $env:RUSTFLAGS = $prevFlags
            Pop-Location
        }
    }

    function Enable-Tls12 {
        # Numeric 3072 enables TLS 1.2 even on older Windows 7 / .NET 4.0 where [Net.SecurityProtocolType]::Tls12 is undefined.
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}
    }

    function Get-File([string]$Url, [string]$OutFile) {
        Enable-Tls12
        if (Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue) {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -Headers @{'User-Agent'='ztree-installer'} -TimeoutSec 90
        } else {
            $wc = New-Object Net.WebClient
            try {
                $wc.Headers.Add('User-Agent', 'ztree-installer')
                $wc.DownloadFile($Url, $OutFile)
            } finally { $wc.Dispose() }
        }
    }

    function Compute-Sha256Hex([string]$FilePath) {
        if (Get-Command Get-FileHash -ErrorAction SilentlyContinue) {
            return (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        $fs = [IO.File]::OpenRead($FilePath)
        try {
            $hash = $sha.ComputeHash($fs)
            return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
        } finally {
            $fs.Dispose()
            $sha.Dispose()
        }
    }

    function Get-Release([string]$Scratch) {
        $target = Get-Target
        $url = "https://github.com/$RepoSlug/releases/latest/download"
        if ($Version -and $Version -ne 'latest') { $url = "https://github.com/$RepoSlug/releases/download/v$Version" }
        Write-Step "download ZenTree for $target from $url"
        if ($DryRun) { return $Scratch }

        $null = [IO.Directory]::CreateDirectory($Scratch)
        $sums = Join-Path $Scratch 'SHA256SUMS'
        Get-File "$url/SHA256SUMS" $sums
        $pattern = '^([0-9A-Fa-f]{64}) [ *](zentree-[0-9A-Za-z.+-]+-' + [regex]::Escape($target) + '\.zip)$'
        $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -match $pattern })
        if ($found.Count -ne 1) { throw "the release has no single archive for $target" }
        $null = $found[0] -match $pattern
        $want = $Matches[1].ToLowerInvariant()
        $name = $Matches[2]

        $zip = Join-Path $Scratch $name
        Get-File "$url/$name" $zip
        $got = Compute-Sha256Hex $zip
        if ($got -ne $want) { throw "SHA-256 mismatch for ${name}: expected $want, got $got" }
        Write-Host "  -> SHA-256 of $name verified"

        $out = Join-Path $Scratch 'out'
        $null = [IO.Directory]::CreateDirectory($out)
        $hasZipFile = $false
        try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop; $hasZipFile = $true } catch {}
        if ($hasZipFile) {
            $archive = [IO.Compression.ZipFile]::OpenRead($zip)
            try {
                foreach ($entry in $archive.Entries) {
                    if ($entry.FullName -match '^[\\/]|:|(^|[\\/])\.\.([\\/]|$)') {
                        throw "refusing to extract ${name}, which has unsafe path '$($entry.FullName)'"
                    }
                }
            } finally {
                $archive.Dispose()
            }
            [IO.Compression.ZipFile]::ExtractToDirectory($zip, $out)
        } else {
            $sh = New-Object -ComObject Shell.Application
            $nsZip = $sh.NameSpace($zip)
            $nsDst = $sh.NameSpace($out)
            if ($null -eq $nsZip -or $null -eq $nsDst) { throw "cannot open zip archive $zip" }
            $nsDst.CopyHere($nsZip.Items(), 0x614)
        }
        $sub = Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($name))
        if (Test-Path -LiteralPath (Join-Path $sub 'ztree.exe') -PathType Leaf) { return $sub }
        return $out
    }

    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'this installer is for Windows; use install.sh elsewhere' }
    if (-not $env:USERPROFILE -or -not [IO.Path]::IsPathRooted($env:USERPROFILE)) { throw 'USERPROFILE is not set to a folder' }
    if ($Mode -in 'side-by-side', 'standalone') { $Mode = 'ztree-only' }
    $Version = $Version -replace '^v(?=\d)', ''
    if ($Version -and $Version -ne 'latest' -and $Version -notmatch '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$') {
        throw "invalid -Version '$Version' (expected latest, or a version such as 0.1.0)"
    }
    if (-not $Prefix) { $Prefix = $env:ZTREE_INSTALL_DIR }
    if (-not $Prefix) { $Prefix = $env:ZTREE_INSTALL_PREFIX }
    if (-not $Prefix) { $Prefix = Join-Path $env:USERPROFILE '.local\bin' }
    $Prefix = Resolve-Prefix $Prefix

    if ($Uninstall) {
        Write-Host "Uninstalling ZenTree from $Prefix"
        $zt = Join-Path $Prefix 'ztree.exe'
        if ((Test-Exists $zt) -and (Test-Managed $zt)) {
            $prevInst = $env:ZTREE_INSTALL_DIR
            $env:ZTREE_INSTALL_DIR = $Prefix
            try {
                if ($DryRun) { & $zt --uninstall --dry-run } else { & $zt --uninstall }
            } finally {
                $env:ZTREE_INSTALL_DIR = $prevInst
            }
        } else {
            foreach ($stem in @('git-zwt', 'git-ztree', 'zwt', 'ztree')) {
                $cand = Join-Path $Prefix "$stem.exe"
                if ((Test-Exists $cand) -and (Test-Managed $cand)) {
                    Write-Step "remove $cand"
                    if (-not $DryRun) { Remove-Quietly $cand }
                }
            }
        }
        Write-Host 'Done.'
        return
    }

    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('ztree-install-' + [guid]::NewGuid().ToString('N'))
    try {
        $here = if ($PSVersionTable.PSVersion.Major -ge 3) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
        Write-Host "Installing ZenTree to $Prefix (mode: $Mode)"
        if (-not $Version -and $here -and (Split-Path -Leaf $here) -eq 'scripts' -and
            (Test-Checkout (Split-Path -Parent $here))) {
            $source = Build-Checkout (Split-Path -Parent $here)
        } elseif (-not $Version -and $here -and (Test-Path -LiteralPath (Join-Path $here 'ztree.exe') -PathType Leaf)) {
            $source = $here
        } else {
            $source = Get-Release $scratch
        }

        $exe = Join-Path $source 'ztree.exe'
        if (-not $DryRun -and -not (Test-Managed $exe)) { throw "'$exe' is missing or is not a ZenTree binary" }
        if (-not $DryRun) {
            if (Get-Command Unblock-File -ErrorAction SilentlyContinue) {
                Unblock-File -LiteralPath $exe -ErrorAction SilentlyContinue
            }
            $banner = @(& $exe --ztree-version)
            if ($LASTEXITCODE -ne 0 -or -not $banner) { throw "'$exe' does not run on this computer" }
            $null = [IO.Directory]::CreateDirectory($Prefix)
        }

        Install-Binary $exe 'ztree'
        Install-Binary $exe 'zwt'
        if ($Mode -eq 'auto') {
            Install-Binary $exe 'git-ztree'
            Install-Binary $exe 'git-zwt'
            if (-not $DryRun) {
                $prevInst = $env:ZTREE_INSTALL_DIR
                $env:ZTREE_INSTALL_DIR = $Prefix
                try { & (Join-Path $Prefix 'ztree.exe') --audit-agents --fix | Out-Host } finally { $env:ZTREE_INSTALL_DIR = $prevInst }
            }
        }
        if (-not $DryRun -and $NoAutoUpdate) {
            try { & (Join-Path $Prefix 'ztree.exe') --auto-update off *> $null } catch {}
        }
        if (-not $NoPath) {
            $null = Edit-UserPath $true
            if (-not $DryRun -and -not (Test-InPath $env:Path)) { $env:Path = "$Prefix;$env:Path" }
        }
    } finally {
        if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue }
    }
    if ($DryRun) { return }
    Write-Host "Installed $($banner[0])"
    if (-not $NoPath) { Write-Host 'Open a new terminal to use ztree and zwt everywhere.' }
}
