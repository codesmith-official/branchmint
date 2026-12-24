# Source distribution fallback; does not install Rust, change PATH or start services.
$ErrorActionPreference='Stop'
$cargo=Get-Command cargo -ErrorAction SilentlyContinue
if(!$cargo){throw 'Rust/Cargo not found. Install official Rust prerequisites only with your approval.'}
$manifest=Join-Path (Split-Path -Parent $PSScriptRoot) 'native\Cargo.toml'
& $cargo.Source build --release --locked --manifest-path $manifest
if($LASTEXITCODE -ne 0){throw 'Native release build failed'}
Write-Output 'BranchMint native release built. Restart the local MCP session.'
