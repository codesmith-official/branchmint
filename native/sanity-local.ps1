# Local development helper, not a runtime installer. This script never installs software.
param([switch]$Gnu,[switch]$Live)
$ErrorActionPreference='Stop'
$manifest=Join-Path $PSScriptRoot 'Cargo.toml'
$cargo=Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
$rustc=Join-Path $env:USERPROFILE '.cargo\bin\rustc.exe'
if(!(Test-Path -LiteralPath $cargo)){throw 'Rust/Cargo not installed'}
$env:PATH="$(Split-Path -Parent $cargo);$env:PATH"
$toolchain=@()
if($Gnu){
  if($env:OS -ne 'Windows_NT'){throw '-Gnu is only for the local Windows GNU development toolchain'}
  $toolchain=@('+stable-x86_64-pc-windows-gnu')
  $sysroot=(& $rustc @toolchain --print sysroot).Trim()
  if($LASTEXITCODE -ne 0){throw 'GNU Rust toolchain unavailable'}
  $base=Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin'
  $dlltool=Join-Path $env:LOCALAPPDATA 'BranchMintBuild\llvm\llvm-dlltool.exe'
  $ar=Join-Path $base 'llvm-ar.exe'
  if(!(Test-Path -LiteralPath $dlltool) -or !(Test-Path -LiteralPath $ar)){throw 'Local LLVM tools not configured'}
  if((Get-FileHash -LiteralPath $dlltool).Hash -ne (Get-FileHash -LiteralPath $ar).Hash){throw 'Local LLVM DLL tool differs from official Rust LLVM tool'}
  $env:PATH="$base;$base\gcc-ld;$base\self-contained;$env:PATH"
  # Direct LLD is required for LLVM-generated short import libraries. The bundled
  # GCC driver can silently select GNU ld, producing a startup access violation.
  $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=Join-Path $base 'gcc-ld\ld.lld.exe'
  $env:CARGO_ENCODED_RUSTFLAGS=(('-C',"dlltool=$dlltool",'-C','linker-flavor=ld') -join [char]31)
  $env:CARGO_ENCODED_RUSTDOCFLAGS=$env:CARGO_ENCODED_RUSTFLAGS
}
function Run-Cargo([string[]]$CargoArguments){
  & $cargo @toolchain @CargoArguments
  if($LASTEXITCODE -ne 0){throw "Cargo check failed: $($CargoArguments -join ' ')"}
}
Run-Cargo @('fmt','--manifest-path',$manifest,'--','--check')
Run-Cargo @('clippy','--manifest-path',$manifest,'--locked','--all-targets','-j','2','--','-D','warnings')
Run-Cargo @('test','--manifest-path',$manifest,'--locked','-j','2')
if($Live){Run-Cargo @('test','--manifest-path',$manifest,'--locked','-j','2','--','--ignored','--test-threads=1')}
Write-Output 'Native local sanity PASS'
