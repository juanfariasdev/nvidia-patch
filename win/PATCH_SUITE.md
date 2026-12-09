# Windows NVENC Patch & GPU Performance Suite

All-in-one PowerShell + NVAPI DRS utility for Windows (`win/Patch.ps1` + `win/RunPatch.bat`), with zero external `.exe` dependencies.

## Quick Start

Double-click `win/RunPatch.bat` or run from a terminal:

```powershell
.\win\RunPatch.bat
```

The interactive menu auto-detects your Windows platform, installed NVIDIA driver version, DLL patch status, signature-check bypass state, and live NVAPI DRS settings (`GPU Profile`, `Gaming Tweaks`, `DLSS Override`).

## Features & Submenus

### 1. NVENC Patch & Driver
- **Apply Official NVENC Patch:** Parses `.1337` files natively (resolving PE RVA-to-file-offset automatically), creates backups in `win/backup/<version>/`, and patches `System32\nvencodeapi64.dll` and `SysWOW64\nvencodeapi.dll`.
- **Beta Auto-Patch (Experimental):** For drivers without an official `.1337` folder yet, reuses `BYTECODE_GENERATIONS` from `win/tools/autopatch/autopatch.py` and patches only on an unambiguous single match.
- **Rollback:** Restores the backed-up original DLLs.
- **Skip Signature Check:** Toggles `win/skip_sig_check/skip_sig_check.reg` in `HKLM` for NVIDIA streaming software.

### 2. GPU Performance & Profiles (Native `nvapi64.dll` DRS)
- **P0 State + Global rBAR (`-ApplyP0Rebar` / `-RestoreProfile`):** Disables `CUDA - Force P2 State` (`0x50166C5E = 0`) so VRAM stays at full `P0` clock during CUDA/NVENC workloads, and enables `rBAR` globally. Restore deletes the user overrides via `DRS_DeleteProfileSetting`.
- **Gaming Tweaks (`-ApplyGamingTweaks` / `-RestoreGamingTweaks`):** Toggles `Power Management = Prefer maximum performance`, `Ultra Low Latency = On`, and `Shader Cache Size = Unlimited`. Restore deletes the user overrides back to native driver defaults.
- **DLSS Override (`-EnableDlssOverride` / `-DisableDlssOverride`):** Enables driver-level DLSS-SR latest DLL override + `Preset K (Transformer)` (`0x10E41E01 = 1`, `0x10E41DF3 = 0xB`).

### 3. Benchmark & Maintenance
- **NVENC + CUDA Benchmark (`win/tools/patch-tester/nvenc-benchmark.ps1` / `RunPatch.bat -Test`):**
  - `[1/4]` Raw 1080p P4 NVENC throughput
  - `[2/4]` 15-session simultaneous `h264_nvenc` concurrency test
  - `[3/4]` 1080p P7 HQ 2-pass quality encode
  - `[4/4]` CUDA Compute & VRAM test (`scale_cuda` 4K + `bilateral_cuda`)
- **Shader Cache Cleaner (`-CleanShaderCache`):** Frees `DXCache`, `GLCache`, `OptixCache`, `D3DSCache`, and `ComputeCache` (skips locked files).
- **Full GPU & System Dump (`-DumpInfo`):** Exports NVAPI DRS settings, DLL SHA-256 hashes, PCIe MSI state, and `nvidia-smi -q` to `win/tools/patch-tester/reports/`.

## CLI Flags

```powershell
.\win\RunPatch.bat -DryRun
.\win\RunPatch.bat -Beta
.\win\RunPatch.bat -Rollback
.\win\RunPatch.bat -ApplyP0Rebar
.\win\RunPatch.bat -RestoreProfile
.\win\RunPatch.bat -ApplyGamingTweaks
.\win\RunPatch.bat -RestoreGamingTweaks
.\win\RunPatch.bat -EnableDlssOverride
.\win\RunPatch.bat -DisableDlssOverride
.\win\RunPatch.bat -SkipSigCheck
.\win\RunPatch.bat -RemoveSigCheck
.\win\RunPatch.bat -CleanShaderCache
.\win\RunPatch.bat -DumpInfo
.\win\RunPatch.bat -Test
```
