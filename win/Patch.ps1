<#
.SYNOPSIS
    Auto-detects Windows platform and NVIDIA driver version, then applies NVENC .1337 patches.
.DESCRIPTION
    Patches System32\nvencodeapi64.dll and SysWOW64\nvencodeapi.dll with automatic backups under
    win\backup\<version>\. Supports -Beta bytecode scanning (reusing BYTECODE_GENERATIONS from
    win/tools/autopatch/autopatch.py), -Rollback, -DryRun, and interactive -Menu.
#>
[CmdletBinding()]
param(
    [string]$DriverVersion,
    [string]$Platform,
    [switch]$DryRun,
    [switch]$Rollback,
    [switch]$Beta,
    [switch]$Menu,
    [switch]$SkipSigCheck,
    [switch]$RemoveSigCheck,
    [switch]$ApplyP0Rebar,
    [switch]$RestoreProfile,
    [switch]$ApplyGamingTweaks,
    [switch]$RestoreGamingTweaks,
    [switch]$CleanShaderCache,
    [switch]$EnableDlssOverride,
    [switch]$DisableDlssOverride,
    [switch]$DumpInfo
)

$ErrorActionPreference = 'Stop'

function Request-Elevation {
    param([string]$ScriptPath, [hashtable]$BoundParams)
    $argsOut = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$ScriptPath`"")
    foreach ($k in $BoundParams.Keys) {
        $v = $BoundParams[$k]
        if ($v -is [System.Management.Automation.SwitchParameter] -or $v -is [bool]) {
            if ([bool]$v) { $argsOut += "-$k" }
        } else {
            $argsOut += "-$k", "`"$v`""
        }
    }
    Write-Host 'Requesting Administrator privileges...' -ForegroundColor Yellow
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList ($argsOut -join ' ') -Verb RunAs -Wait -PassThru
    exit $p.ExitCode
}

function Get-WindowsPlatformDir {
    $os = [System.Environment]::OSVersion.Version
    $instType = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name InstallationType -EA SilentlyContinue).InstallationType
    if (-not $instType -or $instType -eq 'Client') {
        if ($os.Major -ge 10) { return 'win10_x64' }
        return 'win7_x64'
    }
    if ($os.Major -lt 10) { return 'ws2012_x64' }
    if ($os.Build -lt 17763) { return 'ws2016_x64' }
    if ($os.Build -lt 20348) { return 'ws2019_x64' }
    return 'ws2022_x64'
}

function Get-InstalledDriverVersion {
    $smi = Get-Command 'nvidia-smi' -EA SilentlyContinue
    if ($smi) {
        $out = & $smi.Source --query-gpu=driver_version --format=csv,noheader 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) {
            $ver = ($out | Select-Object -First 1).Trim()
            if ($ver -match '^\d+\.\d+$') { return $ver }
        }
    }
    $dll = Join-Path $env:WINDIR 'System32\nvencodeapi64.dll'
    if ((Test-Path $dll) -and ((Get-Item $dll).VersionInfo.FileVersion -match '\d+\.\d+\.(\d+)\.(\d+)')) {
        $raw = $Matches[1] + $Matches[2].PadLeft(4, '0')
        if ($raw.Length -ge 5) {
            $t = $raw.Substring($raw.Length - 5)
            return $t.Substring(0, 3) + '.' + $t.Substring(3, 2)
        }
    }
    throw 'Unable to auto-detect NVIDIA driver version. Pass -DriverVersion explicitly.'
}

function Resolve-PatchDirectory {
    param([string]$PlatformRoot, [string]$Version)
    $direct = Join-Path $PlatformRoot $Version
    if (Test-Path $direct -PathType Container) { return $direct }

    $hits = @("nsd_$Version", "quadro_$Version", "rtx_$Version") |
        ForEach-Object { Join-Path $PlatformRoot $_ } |
        Where-Object { Test-Path $_ -PathType Container }
    if ($hits.Count -eq 1) { return $hits[0] }
    if ($hits.Count -gt 1) {
        throw "Multiple variants found for $Version ($((($hits | ForEach-Object { Split-Path $_ -Leaf }) -join ', '))). Pass -DriverVersion."
    }
    return $null
}

function Convert-RvaToFileOffset {
    param([byte[]]$PeBytes, [long]$Rva)
    if ($PeBytes.Length -lt 0x40 -or $PeBytes[0] -ne 0x4D -or $PeBytes[1] -ne 0x5A) { return $null }
    $pe = [BitConverter]::ToInt32($PeBytes, 0x3C)
    if ($pe -lt 0 -or ($pe + 24) -gt $PeBytes.Length -or $PeBytes[$pe] -ne 0x50 -or $PeBytes[$pe + 1] -ne 0x45) { return $null }

    $numSec = [BitConverter]::ToUInt16($PeBytes, $pe + 6)
    $optSize = [BitConverter]::ToUInt16($PeBytes, $pe + 20)
    $secTable = $pe + 24 + $optSize
    for ($i = 0; $i -lt $numSec; $i++) {
        $s = $secTable + ($i * 40)
        if (($s + 40) -gt $PeBytes.Length) { break }
        $vSize = [BitConverter]::ToUInt32($PeBytes, $s + 8)
        $vAddr = [BitConverter]::ToUInt32($PeBytes, $s + 12)
        $rSize = [BitConverter]::ToUInt32($PeBytes, $s + 16)
        $rPtr  = [BitConverter]::ToUInt32($PeBytes, $s + 20)
        if ($Rva -ge $vAddr -and $Rva -lt ($vAddr + [Math]::Max($vSize, $rSize))) {
            return ($Rva - $vAddr + $rPtr)
        }
    }
    return $null
}

function Resolve-1337Patch {
    param([byte[]]$DllBytes, [string]$PatchFilePath)
    $lines = Get-Content -Path $PatchFilePath -Encoding ASCII
    if (-not $lines -or $lines.Count -lt 2 -or -not $lines[0].Trim().StartsWith('>')) {
        throw "Invalid .1337 file: $PatchFilePath"
    }
    $entries = foreach ($line in $lines[1..($lines.Count - 1)]) {
        $t = $line.Trim()
        if (-not $t) { continue }
        if ($t -notmatch '^([0-9A-Fa-f]+):([0-9A-Fa-f]{2})->([0-9A-Fa-f]{2})$') {
            throw "Unrecognized line in ${PatchFilePath}: '$t'"
        }
        [PSCustomObject]@{ Addr = [Convert]::ToInt64($Matches[1], 16); Old = [Convert]::ToByte($Matches[2], 16); New = [Convert]::ToByte($Matches[3], 16) }
    }

    # Try PE RVA-to-file-offset first (standard for autopatch .1337), then raw file offset fallback
    foreach ($useRva in @($true, $false)) {
        $mapped = @(); $valid = $true
        foreach ($e in $entries) {
            $off = if ($useRva) { Convert-RvaToFileOffset -PeBytes $DllBytes -Rva $e.Addr } else { $e.Addr }
            if ($null -eq $off -or $off -lt 0 -or $off -ge $DllBytes.Length) { $valid = $false; break }
            $mapped += [PSCustomObject]@{ Offset = [int]$off; OldByte = $e.Old; NewByte = $e.New }
        }
        if (-not $valid) { continue }
        $isOrig = ($mapped | Where-Object { $DllBytes[$_.Offset] -ne $_.OldByte }).Count -eq 0
        $isNew  = ($mapped | Where-Object { $DllBytes[$_.Offset] -ne $_.NewByte }).Count -eq 0
        if ($isOrig -or $isNew) {
            return [PSCustomObject]@{ Mapped = $mapped; IsPatched = $isNew; IsOriginal = $isOrig }
        }
    }
    return [PSCustomObject]@{ Mapped = @(); IsPatched = $false; IsOriginal = $false }
}

function Get-BytecodeGenerations {
    $autopatch = Join-Path $PSScriptRoot 'tools\autopatch\autopatch.py'
    if (-not (Test-Path $autopatch)) { throw "Missing autopatch.py at $autopatch" }
    $src = Get-Content -Path $autopatch -Raw
    if ($src -notmatch '(?s)BYTECODE_GENERATIONS\s*=\s*\((.*?)\n\)') {
        throw "Could not parse BYTECODE_GENERATIONS from $autopatch"
    }
    $block = $Matches[1]
    $pairs = [regex]::Matches($block, '\(\s*"([0-9A-Fa-f]+)"\s*,\s*"([0-9A-Fa-f]+)"\s*\)')
    $list = foreach ($m in $pairs) {
        @{ Search = $m.Groups[1].Value; Replace = $m.Groups[2].Value }
    }
    if ($list.Count -eq 0) { throw "No bytecode pairs parsed from $autopatch" }
    return $list
}

function Find-BytePatternOffsets {
    param([byte[]]$Data, [byte[]]$Pattern)
    $hits = @(); $first = $Pattern[0]; $limit = $Data.Length - $Pattern.Length
    for ($i = 0; $i -le $limit; $i++) {
        if ($Data[$i] -ne $first) { continue }
        $ok = $true
        for ($j = 1; $j -lt $Pattern.Length; $j++) {
            if ($Data[$i + $j] -ne $Pattern[$j]) { $ok = $false; break }
        }
        if ($ok) { $hits += $i; if ($hits.Count -gt 1) { break } }
    }
    return $hits
}

function Set-SystemFileWritable {
    param([string]$FilePath)
    & takeown.exe /F $FilePath /A | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "takeown failed on $FilePath (exit $LASTEXITCODE)" }
    & icacls.exe $FilePath /grant '*S-1-5-32-544:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $FilePath (exit $LASTEXITCODE)" }
}

function Write-PatchedDll {
    param([string]$DllPath, [byte[]]$Bytes, [object[]]$Mapped, [string]$BackupDir, [switch]$DryRun)
    if ($DryRun) { Write-Host "  [DRY-RUN] Ready to patch ($($Mapped.Count) bytes)." -ForegroundColor Yellow; return }
    if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
    $bak = Join-Path $BackupDir ("$(Split-Path $DllPath -Leaf).bak")
    if (-not (Test-Path $bak)) { Copy-Item $DllPath $bak -Force; Write-Host "  Backup saved: $bak" -ForegroundColor Gray }
    Set-SystemFileWritable -FilePath $DllPath
    foreach ($e in $Mapped) { $Bytes[$e.Offset] = $e.NewByte }
    [System.IO.File]::WriteAllBytes($DllPath, $Bytes)
    Write-Host "  [OK] Patch applied ($($Mapped.Count) bytes)." -ForegroundColor Green
}

function Invoke-DllPatch {
    param([string]$DllPath, [string]$PatchFilePath, [string]$BackupDir, [switch]$DryRun)
    Write-Host "`nTarget: $DllPath`nPatch : $PatchFilePath" -ForegroundColor Cyan
    if (-not (Test-Path $DllPath)) { throw "Target DLL not found: $DllPath" }
    $bytes = [System.IO.File]::ReadAllBytes($DllPath)
    $res = Resolve-1337Patch -DllBytes $bytes -PatchFilePath $PatchFilePath
    if ($res.IsPatched) { Write-Host '  [OK] Already patched.' -ForegroundColor Green; return }
    if (-not $res.IsOriginal) { throw "Byte mismatch in $DllPath for $PatchFilePath." }
    Write-PatchedDll -DllPath $DllPath -Bytes $bytes -Mapped $res.Mapped -BackupDir $BackupDir -DryRun:$DryRun
}

function Invoke-BetaBytecodePatch {
    param([string]$DllPath, [string]$BackupDir, [object[]]$Generations, [switch]$DryRun)
    Write-Host "`nTarget: $DllPath" -ForegroundColor Cyan
    Write-Host 'Mode  : Beta auto-patch (bytecode signature scan)' -ForegroundColor Yellow
    if (-not (Test-Path $DllPath)) { throw "Target DLL not found: $DllPath" }
    $bytes = [System.IO.File]::ReadAllBytes($DllPath)

    foreach ($g in $Generations) {
        $sBytes = [byte[]]@(); for ($i = 0; $i -lt $g.Search.Length; $i += 2) { $sBytes += [Convert]::ToByte($g.Search.Substring($i, 2), 16) }
        $rBytes = [byte[]]@(); for ($i = 0; $i -lt $g.Replace.Length; $i += 2) { $rBytes += [Convert]::ToByte($g.Replace.Substring($i, 2), 16) }

        $orig = Find-BytePatternOffsets -Data $bytes -Pattern $sBytes
        if ($orig.Count -eq 1) {
            $mapped = for ($i = 0; $i -lt $sBytes.Length; $i++) {
                if ($sBytes[$i] -ne $rBytes[$i]) { [PSCustomObject]@{ Offset = $orig[0] + $i; OldByte = $sBytes[$i]; NewByte = $rBytes[$i] } }
            }
            Write-Host ("  Matched signature $($g.Search) at 0x{0:X}" -f $orig[0]) -ForegroundColor Gray
            Write-PatchedDll -DllPath $DllPath -Bytes $bytes -Mapped $mapped -BackupDir $BackupDir -DryRun:$DryRun
            return
        }
        $patched = Find-BytePatternOffsets -Data $bytes -Pattern $rBytes
        if ($patched.Count -eq 1) {
            Write-Host ("  [OK] Already patched (signature matched at 0x{0:X})." -f $patched[0]) -ForegroundColor Green
            return
        }
    }
    throw "No known NVENC bytecode signature matched unambiguously in $DllPath."
}

$Script:SigCheckGuid = '{41FCC608-8496-4DEF-B43E-7D9BD675A6FF}'
$Script:SigCheckKeys = @(
    'HKLM:\SOFTWARE\NVIDIA Corporation\Global',
    'HKLM:\SYSTEM\CurrentControlSet\Services\nvlddmkm'
)

function Get-SigCheckStatus {
    foreach ($k in $Script:SigCheckKeys) {
        $val = (Get-ItemProperty -Path $k -Name $Script:SigCheckGuid -EA SilentlyContinue).($Script:SigCheckGuid)
        if ($val -ne 1) { return $false }
    }
    return $true
}

function Invoke-SkipSigCheck {
    param([switch]$Remove, [switch]$DryRun)
    if ($Remove) {
        if ($DryRun) { Write-Host '[DRY-RUN] Would remove Skip Signature Check registry keys.' -ForegroundColor Yellow; return }
        foreach ($k in $Script:SigCheckKeys) { Remove-ItemProperty -Path $k -Name $Script:SigCheckGuid -EA SilentlyContinue }
        Write-Host '[OK] Skip Signature Check registry keys removed.' -ForegroundColor Green
        return
    }
    $regPath = Join-Path $PSScriptRoot 'skip_sig_check\skip_sig_check.reg'
    if (-not (Test-Path $regPath)) { throw "Missing registry file: $regPath" }
    if ($DryRun) { Write-Host "[DRY-RUN] Would import registry keys from $regPath" -ForegroundColor Yellow; return }
    & reg.exe import $regPath
    if ($LASTEXITCODE -ne 0) { throw "reg import failed (exit $LASTEXITCODE)" }
    Write-Host '[OK] Skip Signature Check registry keys applied (reboot/driver restart may be required).' -ForegroundColor Green
}

function Initialize-NvapiDrs {
    if ('NvapiDrsClient' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class NvapiDrsClient {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibrary(string lpFileName);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate IntPtr QueryInterfaceDel(uint id);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int InitDel();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int CreateSessionDel(ref IntPtr hSession);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int DestroySessionDel(IntPtr hSession);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int LoadSettingsDel(IntPtr hSession);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int SaveSettingsDel(IntPtr hSession);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int GetBaseProfileDel(IntPtr hSession, ref IntPtr hProfile);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int GetSettingDel(IntPtr hSession, IntPtr hProfile, uint settingId, ref NVDRS_SETTING setting, ref uint x);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int SetSettingDel(IntPtr hSession, IntPtr hProfile, ref NVDRS_SETTING setting, uint x, uint y);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate int DeleteSettingDel(IntPtr hSession, IntPtr hProfile, uint settingId);

    [StructLayout(LayoutKind.Sequential, Pack = 8, CharSet = CharSet.Unicode)]
    private struct NVDRS_SETTING {
        public uint version;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 2048)] public string settingName;
        public uint settingId;
        public int settingType;     // 0 = DWORD, 4 = QWORD
        public int settingLocation;
        public uint isCurrentPredefined;
        public uint isPredefinedValid;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4100)] public byte[] predefinedValue;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4100)] public byte[] currentValue;
    }

    private static QueryInterfaceDel _qi;
    private static CreateSessionDel _create;
    private static DestroySessionDel _destroy;
    private static LoadSettingsDel _load;
    private static SaveSettingsDel _save;
    private static GetBaseProfileDel _base;
    private static GetSettingDel _get;
    private static SetSettingDel _set;
    private static DeleteSettingDel _del;

    private static T GetDel<T>(uint id1, uint id2 = 0) where T : class {
        IntPtr p = _qi(id1);
        if (p == IntPtr.Zero && id2 != 0) p = _qi(id2);
        if (p == IntPtr.Zero) throw new Exception("NVAPI function not found: 0x" + id1.ToString("X8"));
        return Marshal.GetDelegateForFunctionPointer(p, typeof(T)) as T;
    }

    private static void EnsureInit() {
        if (_create != null) return;
        IntPtr mod = LoadLibrary("nvapi64.dll");
        if (mod == IntPtr.Zero) throw new Exception("Failed to load nvapi64.dll");
        IntPtr qiPtr = GetProcAddress(mod, "nvapi_QueryInterface");
        if (qiPtr == IntPtr.Zero) throw new Exception("nvapi_QueryInterface not found");
        _qi = (QueryInterfaceDel)Marshal.GetDelegateForFunctionPointer(qiPtr, typeof(QueryInterfaceDel));
        var init = GetDel<InitDel>(0x0150E828);
        int st = init();
        if (st != 0) throw new Exception("NvAPI_Initialize failed: " + st);
        _create  = GetDel<CreateSessionDel>(0x0694D52E);
        _destroy = GetDel<DestroySessionDel>(0xDAD9CFF8);
        _load    = GetDel<LoadSettingsDel>(0x375DBD6B);
        _save    = GetDel<SaveSettingsDel>(0xFCBC7E14);
        _base    = GetDel<GetBaseProfileDel>(0xDA8466A0);
        _get     = GetDel<GetSettingDel>(0xEA99498D, 0x73BF8338);
        _set     = GetDel<SetSettingDel>(0x8A2CF5F5, 0x577DD202);
        _del     = GetDel<DeleteSettingDel>(0xD20D29DF, 0xE4A26362);
    }

    private static NVDRS_SETTING NewSetting(uint id, int type) {
        return new NVDRS_SETTING {
            version = (uint)Marshal.SizeOf(typeof(NVDRS_SETTING)) | (1u << 16),
            settingId = id,
            settingType = type,
            predefinedValue = new byte[4100],
            currentValue = new byte[4100]
        };
    }

    public static long GetBaseDword(uint settingId) {
        EnsureInit();
        IntPtr hSess = IntPtr.Zero, hProf = IntPtr.Zero;
        if (_create(ref hSess) != 0) return -1;
        try {
            if (_load(hSess) != 0 || _base(hSess, ref hProf) != 0) return -1;
            var s = NewSetting(settingId, 0);
            uint x = 0;
            if (_get(hSess, hProf, settingId, ref s, ref x) != 0) return -1;
            return BitConverter.ToUInt32(s.currentValue, 0);
        } finally { _destroy(hSess); }
    }

    public static void ApplyDwords(uint[] dwordIds, uint[] dwordVals) {
        EnsureInit();
        IntPtr hSess = IntPtr.Zero, hProf = IntPtr.Zero;
        int st = _create(ref hSess);
        if (st != 0) throw new Exception("DRS_CreateSession failed: " + st);
        try {
            st = _load(hSess);
            if (st != 0) throw new Exception("DRS_LoadSettings failed: " + st);
            st = _base(hSess, ref hProf);
            if (st != 0) throw new Exception("DRS_GetBaseProfile failed: " + st);

            for (int i = 0; i < dwordIds.Length; i++) {
                var s = NewSetting(dwordIds[i], 0);
                Buffer.BlockCopy(BitConverter.GetBytes(dwordVals[i]), 0, s.currentValue, 0, 4);
                st = _set(hSess, hProf, ref s, 0, 0);
                if (st != 0) throw new Exception("DRS_SetSetting(0x" + dwordIds[i].ToString("X8") + ") failed: " + st);
            }
            st = _save(hSess);
            if (st != 0) throw new Exception("DRS_SaveSettings failed: " + st);
        } finally { _destroy(hSess); }
    }

    public static void DeleteSettings(uint[] settingIds) {
        EnsureInit();
        IntPtr hSess = IntPtr.Zero, hProf = IntPtr.Zero;
        int st = _create(ref hSess);
        if (st != 0) throw new Exception("DRS_CreateSession failed: " + st);
        try {
            st = _load(hSess);
            if (st != 0) throw new Exception("DRS_LoadSettings failed: " + st);
            st = _base(hSess, ref hProf);
            if (st != 0) throw new Exception("DRS_GetBaseProfile failed: " + st);
            foreach (uint id in settingIds) { _del(hSess, hProf, id); }
            st = _save(hSess);
            if (st != 0) throw new Exception("DRS_SaveSettings failed: " + st);
        } finally { _destroy(hSess); }
    }

    public static void ApplySettings(uint[] dwordIds, uint[] dwordVals, uint qwordId, ulong qwordVal) {
        EnsureInit();
        IntPtr hSess = IntPtr.Zero, hProf = IntPtr.Zero;
        int st = _create(ref hSess);
        if (st != 0) throw new Exception("DRS_CreateSession failed: " + st);
        try {
            st = _load(hSess);
            if (st != 0) throw new Exception("DRS_LoadSettings failed: " + st);
            st = _base(hSess, ref hProf);
            if (st != 0) throw new Exception("DRS_GetBaseProfile failed: " + st);

            for (int i = 0; i < dwordIds.Length; i++) {
                var s = NewSetting(dwordIds[i], 0);
                Buffer.BlockCopy(BitConverter.GetBytes(dwordVals[i]), 0, s.currentValue, 0, 4);
                st = _set(hSess, hProf, ref s, 0, 0);
                if (st != 0) throw new Exception("DRS_SetSetting(0x" + dwordIds[i].ToString("X8") + ") failed: " + st);
            }
            var qs = NewSetting(qwordId, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(qwordVal), 0, qs.currentValue, 0, 8);
            st = _set(hSess, hProf, ref qs, 0, 0);
            if (st != 0) throw new Exception("DRS_SetSetting(0x" + qwordId.ToString("X8") + ") failed: " + st);

            st = _save(hSess);
            if (st != 0) throw new Exception("DRS_SaveSettings failed: " + st);
        } finally { _destroy(hSess); }
    }
}
'@
}

function Get-GpuProfileStatus {
    try {
        Initialize-NvapiDrs
        $p2   = [NvapiDrsClient]::GetBaseDword(0x50166C5E)
        $rbar = [NvapiDrsClient]::GetBaseDword(0x000F00BA)
        if ($p2 -eq 0 -and $rbar -eq 1) {
            return @{ Text = 'P0 + Global rBAR (Unlocked)'; Color = [ConsoleColor]::Green }
        }
        if (($p2 -eq 1 -or $p2 -eq -1) -and ($rbar -eq 0 -or $rbar -eq -1)) {
            return @{ Text = 'Default (P2 + Auto rBAR)'; Color = [ConsoleColor]::Yellow }
        }
        return @{ Text = "Custom (P2=$p2, rBAR=$rbar)"; Color = [ConsoleColor]::Cyan }
    } catch {
        return @{ Text = 'Unavailable (nvapi64.dll)'; Color = [ConsoleColor]::DarkGray }
    }
}

function Invoke-NvidiaProfile {
    param([bool]$EnableP0Rebar, [switch]$DryRun)
    $label = if ($EnableP0Rebar) { 'P0 State + Global rBAR' } else { 'NVIDIA Driver Defaults (delete overrides)' }
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would apply GPU profile via NVAPI DRS: $label" -ForegroundColor Yellow
        return
    }
    Initialize-NvapiDrs
    $ids = [uint32[]]@(0x50166C5E, 0x000F00BA, 0x000BFA21, 0x000F00BB)
    if ($EnableP0Rebar) {
        [NvapiDrsClient]::ApplySettings($ids, [uint32[]]@(0, 1, 2, 1), [uint32]0x000F00FF, [uint64]1073741824)
    } else {
        [NvapiDrsClient]::DeleteSettings([uint32[]]@(0x50166C5E, 0x000F00BA, 0x000BFA21, 0x000F00BB, 0x000F00FF))
    }
    Write-Host "[OK] Applied GPU profile via NVAPI: $label" -ForegroundColor Green
}

function Get-GamingTweaksStatus {
    try {
        Initialize-NvapiDrs
        $pm = [NvapiDrsClient]::GetBaseDword(0x1057EB71)
        $ll = [NvapiDrsClient]::GetBaseDword(0x0005F543)
        $sc = [NvapiDrsClient]::GetBaseDword(0x00AC8497)
        if ($pm -eq 1 -and $ll -ge 1 -and $sc -eq 0xFFFFFFFF) {
            return @{ Text = 'Active (Max Perf + Low Latency + Unlimited Cache)'; Color = [ConsoleColor]::Green }
        }
        return @{ Text = 'Default (Driver Controlled)'; Color = [ConsoleColor]::DarkGray }
    } catch {
        return @{ Text = 'Unavailable (nvapi64.dll)'; Color = [ConsoleColor]::DarkGray }
    }
}

function Invoke-GamingTweaks {
    param([bool]$Enable, [switch]$DryRun)
    $label = if ($Enable) { 'Gaming Tweaks (Max Perf + Low Latency + Unlimited Cache)' } else { 'Driver Defaults (delete overrides)' }
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would apply via NVAPI DRS: $label" -ForegroundColor Yellow
        return
    }
    Initialize-NvapiDrs
    $ids = [uint32[]]@(0x00AC8497, 0x0005F543, 0x10835000, 0x1057EB71)
    if ($Enable) {
        [NvapiDrsClient]::ApplyDwords($ids, [uint32[]]@(0xFFFFFFFF, 1, 1, 1))
    } else {
        [NvapiDrsClient]::DeleteSettings($ids)
    }
    Write-Host "[OK] Applied via NVAPI: $label" -ForegroundColor Green
}

function Get-DlssOverrideStatus {
    try {
        Initialize-NvapiDrs
        $en     = [NvapiDrsClient]::GetBaseDword(0x10E41E01)
        $preset = [NvapiDrsClient]::GetBaseDword(0x10E41DF3)
        if ($en -eq 1) {
            return @{ Active = $true; Text = "Active (Latest DLL + Preset 0x$($preset.ToString('X')))"; Color = [ConsoleColor]::Green }
        }
        return @{ Active = $false; Text = 'Default (Game Controlled)'; Color = [ConsoleColor]::DarkGray }
    } catch {
        return @{ Active = $false; Text = 'Unavailable (nvapi64.dll)'; Color = [ConsoleColor]::DarkGray }
    }
}

function Invoke-DlssOverride {
    param([bool]$Enable, [switch]$DryRun)
    $label = if ($Enable) { 'DLSS Override (Latest DLL + Preset K Transformer)' } else { 'DLSS Default (delete overrides)' }
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would apply via NVAPI DRS: $label" -ForegroundColor Yellow
        return
    }
    Initialize-NvapiDrs
    $ids = [uint32[]]@(0x10E41E01, 0x10E41DF3)
    if ($Enable) {
        [NvapiDrsClient]::ApplyDwords($ids, [uint32[]]@(1, 0x0000000B))
    } else {
        [NvapiDrsClient]::DeleteSettings($ids)
    }
    Write-Host "[OK] Applied via NVAPI: $label" -ForegroundColor Green
}

function Invoke-FullSystemDump {
    param([string]$PlatformName, [string]$VersionName, [switch]$DryRun)
    $reportsDir = Join-Path $PSScriptRoot 'tools\patch-tester\reports'
    $stamp = (Get-Date).ToString('yyyy-MM-dd_HH-mm-ss')
    $outPath = Join-Path $reportsDir ("gpu_dump_$stamp.txt")
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would write full GPU & driver dump to $outPath" -ForegroundColor Yellow
        return
    }
    if (-not (Test-Path $reportsDir)) { New-Item -ItemType Directory -Path $reportsDir -Force | Out-Null }

    Initialize-NvapiDrs
    $drsLines = foreach ($id in @(
        @{ Name = 'CUDA - Force P2 State'; Id = 0x50166C5E },
        @{ Name = 'rBAR - Enable';         Id = 0x000F00BA },
        @{ Name = 'rBAR - Enable v2';      Id = 0x000BFA21 },
        @{ Name = 'rBAR - Options';        Id = 0x000F00BB },
        @{ Name = 'Shader Cache Size';     Id = 0x00AC8497 },
        @{ Name = 'Ultra Low Latency CPL'; Id = 0x0005F543 },
        @{ Name = 'Ultra Low Latency En';  Id = 0x10835000 },
        @{ Name = 'Power Management';      Id = 0x1057EB71 },
        @{ Name = 'DLSS Override En';      Id = 0x10E41E01 },
        @{ Name = 'DLSS Preset';           Id = 0x10E41DF3 }
    )) {
        $v = [NvapiDrsClient]::GetBaseDword([uint32]$id.Id)
        $hex = if ($v -ge 0) { "0x$(([uint32]$v).ToString('X8'))" } else { 'DriverDefault' }
        "$($id.Name) (0x$($id.Id.ToString('X8'))) = $v ($hex)"
    }

    $dlls = @(
        (Join-Path $env:WINDIR 'System32\nvencodeapi64.dll'),
        (Join-Path $env:WINDIR 'SysWOW64\nvencodeapi.dll'),
        (Join-Path $env:WINDIR 'System32\nvapi64.dll')
    ) | Where-Object { Test-Path $_ } | ForEach-Object {
        $f = Get-Item $_
        "$($f.FullName) | Ver=$($f.VersionInfo.FileVersion) | Size=$($f.Length) | SHA256=$((Get-FileHash $f.FullName -Algorithm SHA256).Hash)"
    }

    $msi = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI\VEN_10DE*' -Recurse -EA SilentlyContinue |
        Where-Object { $_.PSChildName -eq 'MessageSignaledInterruptProperties' } |
        ForEach-Object { "$($_.PSPath) -> MSISupported=$((Get-ItemProperty $_.PSPath -Name MSISupported -EA SilentlyContinue).MSISupported)" }

    @(
        "=== GPU & DRIVER DUMP ($stamp) ==="
        "Platform: $PlatformName | Driver: $VersionName | SigCheckBypassed: $(Get-SigCheckStatus)"
        ''
        '=== NVAPI DRS BASE PROFILE ==='
        $drsLines
        ''
        '=== SYSTEM DLLS ==='
        $dlls
        ''
        '=== PCIE MSI MODE (VEN_10DE) ==='
        $msi
        ''
        '=== NVIDIA-SMI -Q ==='
        (& nvidia-smi -q 2>&1)
    ) | Out-File -FilePath $outPath -Encoding utf8
    Write-Host "[OK] Full dump saved: $outPath" -ForegroundColor Green
}

function Invoke-ShaderCacheCleaner {
    param([switch]$DryRun)
    $cacheDirs = @(
        (Join-Path $env:LOCALAPPDATA 'NVIDIA\DXCache'),
        (Join-Path $env:LOCALAPPDATA 'NVIDIA\GLCache'),
        (Join-Path $env:LOCALAPPDATA 'NVIDIA\OptixCache'),
        (Join-Path $env:LOCALAPPDATA 'D3DSCache'),
        (Join-Path $env:APPDATA 'NVIDIA\ComputeCache')
    )
    $totalBytes = 0L; $removedBytes = 0L; $skipped = 0
    foreach ($dir in $cacheDirs) {
        if (-not (Test-Path $dir -EA SilentlyContinue)) { continue }
        $files = Get-ChildItem -Path $dir -Recurse -File -EA SilentlyContinue
        $dirBytes = ($files | Measure-Object -Property Length -Sum).Sum
        if (-not $dirBytes) { $dirBytes = 0L }
        $totalBytes += $dirBytes
        $mb = [math]::Round($dirBytes / 1MB, 2)
        if ($DryRun) {
            Write-Host "  [DRY-RUN] $dir -> $mb MB" -ForegroundColor Yellow
            continue
        }
        foreach ($f in $files) {
            try { Remove-Item -LiteralPath $f.FullName -Force -EA Stop; $removedBytes += $f.Length }
            catch { $skipped++ }
        }
        Write-Host "  Cleaned $dir ($mb MB)" -ForegroundColor Gray
    }
    if ($DryRun) {
        Write-Host ("[DRY-RUN] Total shader cache found: {0:N2} MB" -f ($totalBytes / 1MB)) -ForegroundColor Yellow
    } else {
        Write-Host ("[OK] Freed {0:N2} MB of shader cache ({1} in-use files skipped)." -f ($removedBytes / 1MB), $skipped) -ForegroundColor Green
    }
}

function Invoke-Rollback {
    param([string]$BackupDir, [string[]]$TargetDlls, [switch]$DryRun)
    if (-not (Test-Path $BackupDir)) { throw "Backup directory not found: $BackupDir" }
    foreach ($dll in $TargetDlls) {
        $bak = Join-Path $BackupDir ("$(Split-Path $dll -Leaf).bak")
        if (-not (Test-Path $bak)) { Write-Host "  [SKIP] No backup: $bak" -ForegroundColor Yellow; continue }
        if ($DryRun) { Write-Host "  [DRY-RUN] Would restore $bak -> $dll" -ForegroundColor Yellow; continue }
        Set-SystemFileWritable -FilePath $dll
        Copy-Item $bak $dll -Force
        Write-Host "  [OK] Restored $dll" -ForegroundColor Green
    }
}

function Confirm-MenuAction {
    param([string]$Title, [string[]]$Warnings, [ConsoleColor]$Color = [ConsoleColor]::Yellow)
    Write-Host "`n[WARNING] $Title" -ForegroundColor $Color
    foreach ($w in $Warnings) { Write-Host "  - $w" -ForegroundColor $Color }
    return ((Read-Host "`nAre you sure you want to continue? [y/N]").Trim() -match '^(y|yes)$')
}

function Get-PatchStatusSummary {
    param([string[]]$TargetDlls, [string]$PatchDir)
    $states = @()
    $gens = if (-not $PatchDir) { Get-BytecodeGenerations } else { $null }

    for ($idx = 0; $idx -lt $TargetDlls.Count; $idx++) {
        $dll = $TargetDlls[$idx]
        if (-not (Test-Path $dll)) { $states += 'missing'; continue }
        $bytes = [System.IO.File]::ReadAllBytes($dll)

        if ($PatchDir) {
            $pFile = Join-Path $PatchDir ($(if ($idx -eq 0) { 'nvencodeapi64.1337' } else { 'nvencodeapi.1337' }))
            if (-not (Test-Path $pFile)) { $states += 'unknown'; continue }
            $res = Resolve-1337Patch -DllBytes $bytes -PatchFilePath $pFile
            if ($res.IsPatched) { $states += 'patched' }
            elseif ($res.IsOriginal) { $states += 'unpatched' }
            else { $states += 'unknown' }
        } else {
            $found = 'unknown'
            foreach ($g in $gens) {
                $sBytes = [byte[]]@(); for ($i = 0; $i -lt $g.Search.Length; $i += 2) { $sBytes += [Convert]::ToByte($g.Search.Substring($i, 2), 16) }
                $rBytes = [byte[]]@(); for ($i = 0; $i -lt $g.Replace.Length; $i += 2) { $rBytes += [Convert]::ToByte($g.Replace.Substring($i, 2), 16) }
                if ((Find-BytePatternOffsets -Data $bytes -Pattern $rBytes).Count -eq 1) { $found = 'patched'; break }
                if ((Find-BytePatternOffsets -Data $bytes -Pattern $sBytes).Count -eq 1) { $found = 'unpatched'; break }
            }
            $states += $found
        }
    }

    if (($states | Where-Object { $_ -ne 'patched' }).Count -eq 0)   { return @{ Text = 'Patched (Session limit removed)'; Color = [ConsoleColor]::Green } }
    if (($states | Where-Object { $_ -ne 'unpatched' }).Count -eq 0) { return @{ Text = 'Unpatched (Session limit active)'; Color = [ConsoleColor]::Yellow } }
    if (($states -contains 'patched') -and ($states -contains 'unpatched')) { return @{ Text = 'Partially patched (x64/x86 mismatch)'; Color = [ConsoleColor]::Yellow } }
    return @{ Text = 'Unknown (Modified or unrecognized DLL)'; Color = [ConsoleColor]::DarkGray }
}

function Read-MenuChoice {
    param([string[]]$Valid, [string]$Prompt)
    while ($true) {
        $c = (Read-Host $Prompt).Trim().ToUpperInvariant()
        if ($Valid -contains $c) { return $c }
        Write-Host "Invalid selection '$c'. Choose one of: $($Valid -join ', ')." -ForegroundColor Yellow
    }
}

function Show-StatusHeader {
    param([string]$Title, [string]$PlatformName, [string]$VersionName, [bool]$IsSupported, [hashtable]$PatchStatus, [bool]$SigBypassed, [hashtable]$GpuProfileStatus, [hashtable]$GamingStatus, [hashtable]$DlssStatus)
    Write-Host ''
    Write-Host '============================================' -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host '============================================' -ForegroundColor Cyan
    Write-Host "  Platform       : $PlatformName" -ForegroundColor White
    Write-Host "  Driver Version : $VersionName" -ForegroundColor White
    if ($IsSupported) { Write-Host '  Support Status : Officially supported' -ForegroundColor Green }
    else              { Write-Host '  Support Status : Not officially supported' -ForegroundColor Red }
    Write-Host '  Patch Status   : ' -NoNewline -ForegroundColor White
    Write-Host $PatchStatus.Text -ForegroundColor $PatchStatus.Color
    Write-Host '  Sig Check      : ' -NoNewline -ForegroundColor White
    if ($SigBypassed) { Write-Host 'Bypassed (Streaming Fix active)' -ForegroundColor Green }
    else              { Write-Host 'Default (Enforced)' -ForegroundColor DarkGray }
    Write-Host '  GPU Profile    : ' -NoNewline -ForegroundColor White
    Write-Host $GpuProfileStatus.Text -ForegroundColor $GpuProfileStatus.Color
    Write-Host '  Gaming Tweaks  : ' -NoNewline -ForegroundColor White
    Write-Host $GamingStatus.Text -ForegroundColor $GamingStatus.Color
    Write-Host '  DLSS Override  : ' -NoNewline -ForegroundColor White
    Write-Host $DlssStatus.Text -ForegroundColor $DlssStatus.Color
    Write-Host '--------------------------------------------' -ForegroundColor DarkGray
}

function Show-InteractiveMenu {
    param([string]$PlatformName, [string]$VersionName, [bool]$IsSupported, [hashtable]$PatchStatus, [bool]$SigBypassed, [hashtable]$GpuProfileStatus, [hashtable]$GamingStatus, [hashtable]$DlssStatus)
    while ($true) {
        Show-StatusHeader -Title 'NVIDIA NVENC Patch - Main Menu' -PlatformName $PlatformName -VersionName $VersionName -IsSupported $IsSupported -PatchStatus $PatchStatus -SigBypassed $SigBypassed -GpuProfileStatus $gpuProfileStatus -GamingStatus $GamingStatus -DlssStatus $DlssStatus
        Write-Host '  [1] NVENC Patch & Driver' -ForegroundColor White
        Write-Host '  [2] GPU Performance & Profiles (NVAPI)' -ForegroundColor White
        Write-Host '  [3] Benchmark & Maintenance' -ForegroundColor White
        Write-Host '  [0] Exit' -ForegroundColor DarkGray
        Write-Host ''
        $cat = Read-MenuChoice -Valid @('1','2','3','0') -Prompt 'Select a category [0-3]: '
        if ($cat -eq '0') { return 'EXIT' }

        if ($cat -eq '1') {
            Write-Host "`n--- NVENC Patch & Driver ---" -ForegroundColor Cyan
            if ($IsSupported) {
                Write-Host '  [1] Apply Official NVENC Patch ' -NoNewline -ForegroundColor White
                Write-Host '(Officially supported)' -ForegroundColor Green
            } else {
                Write-Host '  [1] Apply Official NVENC Patch (Not officially supported - disabled)' -ForegroundColor DarkGray
            }
            $betaLabel = if ($IsSupported) { '  [2] Beta Auto-Patch (Experimental)' } else { '  [2] Beta Auto-Patch (Experimental - Only option for unsupported driver)' }
            Write-Host $betaLabel -ForegroundColor Red
            Write-Host '  [3] Rollback (Restore Original DLLs)' -ForegroundColor White
            Write-Host '  [4] Dry-Run (Check Patch Status Only)' -ForegroundColor White
            $sigLabel = if ($SigBypassed) { '  [5] Remove Skip Signature Check (Restore Default)' } else { '  [5] Apply Skip Signature Check (Streaming Fix)' }
            Write-Host $sigLabel -ForegroundColor White
            Write-Host '  [0] Back' -ForegroundColor DarkGray
            Write-Host ''
            $valid = if ($IsSupported) { @('1','2','3','4','5','0') } else { @('2','3','4','5','0') }
            $sub = Read-MenuChoice -Valid $valid -Prompt ($(if ($IsSupported) { 'Select an option [0-5]: ' } else { 'Select an option [0,2-5]: ' }))
            if ($sub -eq '0') { continue }
            return "1.$sub"
        }

        if ($cat -eq '2') {
            Write-Host "`n--- GPU Performance & Profiles (NVAPI) ---" -ForegroundColor Cyan
            Write-Host '  [1] Apply GPU Profile: P0 State + Global rBAR' -ForegroundColor White
            Write-Host '  [2] Restore GPU Profile: NVIDIA Defaults' -ForegroundColor White
            Write-Host '  [3] Apply Gaming Tweaks (Max Perf + Low Latency + Unlimited Cache)' -ForegroundColor White
            Write-Host '  [4] Restore Gaming Tweaks (Optimal + LL Off + 16GB Cache)' -ForegroundColor White
            $dlssLabel = if ($DlssStatus.Active) { '  [5] Disable DLSS Override (Restore Game Controlled)' } else { '  [5] Enable DLSS Override (Latest DLL + Preset K Transformer)' }
            Write-Host $dlssLabel -ForegroundColor White
            Write-Host '  [0] Back' -ForegroundColor DarkGray
            Write-Host ''
            $sub = Read-MenuChoice -Valid @('1','2','3','4','5','0') -Prompt 'Select an option [0-5]: '
            if ($sub -eq '0') { continue }
            return "2.$sub"
        }

        if ($cat -eq '3') {
            Write-Host "`n--- Benchmark & Maintenance ---" -ForegroundColor Cyan
            Write-Host '  [1] Run NVENC + CUDA Benchmark (P4 / 15 Sessions / P7 / CUDA)' -ForegroundColor White
            Write-Host '  [2] Clean Shader Cache (DXCache / GLCache / D3DSCache)' -ForegroundColor White
            Write-Host '  [3] Full GPU & System Dump (NVSMI + NVAPI + PCIe)' -ForegroundColor White
            Write-Host '  [0] Back' -ForegroundColor DarkGray
            Write-Host ''
            $sub = Read-MenuChoice -Valid @('1','2','3','0') -Prompt 'Select an option [0-3]: '
            if ($sub -eq '0') { continue }
            return "3.$sub"
        }
    }
}

# --- Main ---

$winRoot = $PSScriptRoot
$detectedPlatform = if ($Platform) { $Platform } else { Get-WindowsPlatformDir }
$detectedVersion  = if ($DriverVersion) { $DriverVersion } else { Get-InstalledDriverVersion }
$patchDir         = Resolve-PatchDirectory -PlatformRoot (Join-Path $winRoot $detectedPlatform) -Version $detectedVersion
$isSupported      = ($null -ne $patchDir)

$targetDlls       = @((Join-Path $env:WINDIR 'System32\nvencodeapi64.dll'), (Join-Path $env:WINDIR 'SysWOW64\nvencodeapi.dll'))

if ($Menu) {
    $patchStatus      = Get-PatchStatusSummary -TargetDlls $targetDlls -PatchDir $patchDir
    $sigBypassed      = Get-SigCheckStatus
    $gpuProfileStatus = Get-GpuProfileStatus
    $gamingStatus     = Get-GamingTweaksStatus
    $dlssStatus       = Get-DlssOverrideStatus
    $sel = Show-InteractiveMenu -PlatformName $detectedPlatform -VersionName $detectedVersion -IsSupported $isSupported -PatchStatus $patchStatus -SigBypassed $sigBypassed -GpuProfileStatus $gpuProfileStatus -GamingStatus $gamingStatus -DlssStatus $dlssStatus
    switch ($sel) {
        'EXIT' { exit 0 }
        '1.1' {
            if (-not (Confirm-MenuAction -Title 'Applying Official NVENC Patch' -Color Yellow -Warnings @(
                'Modifies signed NVIDIA system DLLs in System32 and SysWOW64.',
                'Close apps using NVENC (OBS, Discord, browsers, Plex) before continuing.',
                "A backup will be saved under win\backup\$detectedVersion\ for rollback."
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
        }
        '1.2' {
            if (-not (Confirm-MenuAction -Title 'EXPERIMENTAL: Beta Auto-Patch' -Color Red -Warnings @(
                'Patches system DLLs using heuristic bytecode matching without an official .1337 file.',
                'An incompatible driver may break NVENC until rolled back or reinstalled.',
                "A backup will be saved under win\backup\$detectedVersion\ for rollback."
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
            $Beta = $true
        }
        '1.3' {
            $bakCheck = Join-Path (Join-Path $winRoot 'backup') $detectedVersion
            if (-not (Test-Path $bakCheck)) {
                Write-Host "`n[INFO] No backup found for driver $detectedVersion ($bakCheck). Nothing to roll back." -ForegroundColor Yellow
                exit 0
            }
            if (-not (Confirm-MenuAction -Title 'Rolling Back to Original DLLs' -Color Yellow -Warnings @(
                'Restores backed-up originals and re-enables the NVENC session limit.'
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
            $Rollback = $true
        }
        '1.4' { $DryRun = $true; if (-not $isSupported) { $Beta = $true } }
        '1.5' {
            if ($sigBypassed) {
                if (-not (Confirm-MenuAction -Title 'Removing Skip Signature Check' -Color Yellow -Warnings @(
                    'Removes the signature bypass keys from HKLM.'
                ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
                $RemoveSigCheck = $true
            } else {
                if (-not (Confirm-MenuAction -Title 'Applying Skip Signature Check' -Color Yellow -Warnings @(
                    'Imports win\skip_sig_check\skip_sig_check.reg into HKLM.',
                    'Bypasses DLL signature verification in NVIDIA streaming software.'
                ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
                $SkipSigCheck = $true
            }
        }
        '2.1' {
            if (-not (Confirm-MenuAction -Title 'Applying GPU Profile: P0 State + Global rBAR' -Color Yellow -Warnings @(
                'Disables CUDA P2 state (keeps VRAM at P0 max clock under CUDA/NVENC load).',
                'Forces Resizable BAR globally; some older games may behave differently.'
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
            $ApplyP0Rebar = $true
        }
        '2.2' {
            if (-not (Confirm-MenuAction -Title 'Restoring GPU Profile: NVIDIA Defaults' -Color Yellow -Warnings @(
                'Re-enables default CUDA P2 State (On) and resets rBAR to driver defaults.'
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
            $RestoreProfile = $true
        }
        '2.3' {
            if (-not (Confirm-MenuAction -Title 'Applying Gaming Tweaks' -Color Yellow -Warnings @(
                'Sets Power Management = Prefer maximum performance (higher idle power).',
                'Sets Ultra Low Latency = On and Shader Cache = Unlimited.'
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
            $ApplyGamingTweaks = $true
        }
        '2.4' {
            if (-not (Confirm-MenuAction -Title 'Restoring Gaming Defaults' -Color Yellow -Warnings @(
                'Restores Power Management = Optimal, Low Latency = Off, Shader Cache = 16GB.'
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
            $RestoreGamingTweaks = $true
        }
        '2.5' {
            if ($dlssStatus.Active) {
                if (-not (Confirm-MenuAction -Title 'Disabling DLSS Override' -Color Yellow -Warnings @(
                    'Restores DLSS DLL/Preset control back to each game.'
                ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
                $DisableDlssOverride = $true
            } else {
                if (-not (Confirm-MenuAction -Title 'Enabling DLSS Override' -Color Yellow -Warnings @(
                    'Overrides DLSS-SR with latest installed DLL and Preset K (Transformer).',
                    'For per-game DLAA/scaling tweaks in older titles, see emoose/DLSSTweaks on NexusMods.'
                ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
                $EnableDlssOverride = $true
            }
        }
        '3.1' {
            $bench = Join-Path $winRoot 'tools\patch-tester\nvenc-benchmark.ps1'
            if (-not (Test-Path $bench)) { Write-Host "[ERROR] Not found: $bench" -ForegroundColor Red; exit 1 }
            & $bench; exit $LASTEXITCODE
        }
        '3.2' {
            if (-not (Confirm-MenuAction -Title 'Cleaning Shader Cache' -Color Yellow -Warnings @(
                'Deletes cached DirectX/OpenGL/Compute shaders (games will rebuild them on next launch).',
                'In-use files are skipped automatically.'
            ))) { Write-Host 'Operation cancelled.' -ForegroundColor Gray; exit 0 }
            $CleanShaderCache = $true
        }
        '3.3' { $DumpInfo = $true }
    }
    Write-Host ''
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $DryRun -and -not $CleanShaderCache -and -not $DumpInfo -and -not $isAdmin) {
    $fwd = @{}; foreach ($k in $PSBoundParameters.Keys) { if ($k -ne 'Menu') { $fwd[$k] = $PSBoundParameters[$k] } }
    if ($Rollback)            { $fwd['Rollback'] = $true }
    if ($Beta)                { $fwd['Beta'] = $true }
    if ($SkipSigCheck)        { $fwd['SkipSigCheck'] = $true }
    if ($RemoveSigCheck)      { $fwd['RemoveSigCheck'] = $true }
    if ($ApplyP0Rebar)        { $fwd['ApplyP0Rebar'] = $true }
    if ($RestoreProfile)      { $fwd['RestoreProfile'] = $true }
    if ($ApplyGamingTweaks)   { $fwd['ApplyGamingTweaks'] = $true }
    if ($RestoreGamingTweaks) { $fwd['RestoreGamingTweaks'] = $true }
    if ($EnableDlssOverride)  { $fwd['EnableDlssOverride'] = $true }
    if ($DisableDlssOverride) { $fwd['DisableDlssOverride'] = $true }
    Request-Elevation -ScriptPath $PSCommandPath -BoundParams $fwd
}

Write-Host "Platform      : $detectedPlatform`nDriver Version: $detectedVersion" -ForegroundColor White
$backupDir  = Join-Path (Join-Path $winRoot 'backup') $detectedVersion

try {
    if ($SkipSigCheck)        { Invoke-SkipSigCheck -DryRun:$DryRun; exit 0 }
    if ($RemoveSigCheck)      { Invoke-SkipSigCheck -Remove -DryRun:$DryRun; exit 0 }
    if ($ApplyP0Rebar)        { Invoke-NvidiaProfile -EnableP0Rebar $true  -DryRun:$DryRun; exit 0 }
    if ($RestoreProfile)      { Invoke-NvidiaProfile -EnableP0Rebar $false -DryRun:$DryRun; exit 0 }
    if ($ApplyGamingTweaks)   { Invoke-GamingTweaks  -Enable $true  -DryRun:$DryRun; exit 0 }
    if ($RestoreGamingTweaks) { Invoke-GamingTweaks  -Enable $false -DryRun:$DryRun; exit 0 }
    if ($CleanShaderCache)    { Invoke-ShaderCacheCleaner -DryRun:$DryRun; exit 0 }
    if ($EnableDlssOverride)  { Invoke-DlssOverride -Enable $true  -DryRun:$DryRun; exit 0 }
    if ($DisableDlssOverride) { Invoke-DlssOverride -Enable $false -DryRun:$DryRun; exit 0 }
    if ($DumpInfo)            { Invoke-FullSystemDump -PlatformName $detectedPlatform -VersionName $detectedVersion -DryRun:$DryRun; exit 0 }
    if ($Rollback) { Invoke-Rollback -BackupDir $backupDir -TargetDlls $targetDlls -DryRun:$DryRun; exit 0 }
    if ($Beta) {
        if ($patchDir) { Write-Host "Note: Official patch folder exists ($patchDir), running Beta scan as requested." -ForegroundColor Yellow }
        $gens = Get-BytecodeGenerations
        foreach ($dll in $targetDlls) { Invoke-BetaBytecodePatch -DllPath $dll -BackupDir $backupDir -Generations $gens -DryRun:$DryRun }
        Write-Host "`nDone. Run option [4] Test NVENC in RunPatch.bat to verify." -ForegroundColor Green
        exit 0
    }
    if (-not $patchDir) {
        throw "Unsupported driver '$detectedVersion' (no .1337 folder under '$detectedPlatform'). Re-run with -Beta or choose [5] Beta Auto-Patch in RunPatch.bat."
    }

    Write-Host "Patch Folder  : $patchDir" -ForegroundColor White
    Invoke-DllPatch -DllPath $targetDlls[0] -PatchFilePath (Join-Path $patchDir 'nvencodeapi64.1337') -BackupDir $backupDir -DryRun:$DryRun
    Invoke-DllPatch -DllPath $targetDlls[1] -PatchFilePath (Join-Path $patchDir 'nvencodeapi.1337')   -BackupDir $backupDir -DryRun:$DryRun
    Write-Host "`nDone." -ForegroundColor Green
} catch {
    Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'If a DLL is locked in memory, close apps using NVENC (OBS, Discord, browsers, Plex) and retry.' -ForegroundColor Yellow
    exit 1
}
