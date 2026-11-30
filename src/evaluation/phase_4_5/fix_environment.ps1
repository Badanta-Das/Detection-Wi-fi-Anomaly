<#
.SYNOPSIS
    fix_environment.ps1 - Robust environment initialization and verification script for AWID2 Phase 4.5.
.DESCRIPTION
    Validates required directory variables, creates directories with explicit existence checks,
    verifies Python virtual environment, dependencies (NumPy, Pandas, PyArrow, SciPy, Scikit-Learn),
    and validates Parquet read capability without fragile string interpolation.
#>

$ErrorActionPreference = "Stop"

Write-Host "================================================================="
Write-Host "AWID2 Phase 4.5: Robust Environment Validation and Initialization"
Write-Host "================================================================="

# 1. Define required directories
$baseDir = "D:\Study\Unsupervised Learning\Datasets for projects\New dataset\reports\awid2_filtering\phase_4_5"
$mirrorDir = "d:\Study\Unsupervised Learning\Project anti 2\reports\awid2_filtering\phase_4_5"
$scratchDir = "C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4\scratch"
$correctionsDir = "d:\Study\Unsupervised Learning\Project anti 2\src\evaluation\phase_4_5\corrections"
$pythonExe = "D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe"

# 2. Explicit non-empty checks
$dirVars = @{
    "baseDir" = $baseDir
    "mirrorDir" = $mirrorDir
    "scratchDir" = $scratchDir
    "correctionsDir" = $correctionsDir
}

foreach ($varName in $dirVars.Keys) {
    $val = $dirVars[$varName]
    if ([string]::IsNullOrWhiteSpace($val)) {
        Write-Error "FATAL: Variable `$$varName is null or whitespace. Aborting."
        exit 1
    }
}

# 3. Directory creation and verification
foreach ($varName in $dirVars.Keys) {
    $targetPath = $dirVars[$varName]
    if (-not (Test-Path -LiteralPath $targetPath)) {
        Write-Host "Creating missing directory: $targetPath"
        $null = New-Item -ItemType Directory -Path $targetPath -Force
    }
    
    if (-not (Test-Path -LiteralPath $targetPath)) {
        Write-Error "FATAL: Failed to create or verify directory: $targetPath"
        exit 1
    }
    $resolved = (Resolve-Path -LiteralPath $targetPath).Path
    Write-Host "[PASS] Directory verified: $varName -> $resolved"
}

# 4. Verify Python executable
if (-not (Test-Path -LiteralPath $pythonExe)) {
    Write-Error "FATAL: Python executable not found at: $pythonExe"
    exit 1
}
$resolvedPython = (Resolve-Path -LiteralPath $pythonExe).Path
Write-Host "[PASS] Python executable verified: $resolvedPython"

# 5. Execute Python version check
Write-Host "`nChecking Python Version..."
$pyVerOutput = & $pythonExe --version 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Error "FATAL: Python executable returned non-zero exit code: $LASTEXITCODE"
    exit 1
}
Write-Host "[PASS] Python Version: $pyVerOutput"

# 6. Execute Python Dependency Check (NumPy, Pandas, PyArrow, SciPy, Scikit-Learn)
Write-Host "`nChecking Python Core Dependencies..."
$depCheckCode = @"
import sys
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import scipy
import sklearn

print(f'NumPy: {np.__version__}')
print(f'Pandas: {pd.__version__}')
print(f'PyArrow: {pa.__version__}')
print(f'SciPy: {scipy.__version__}')
print(f'Scikit-Learn: {sklearn.__version__}')

# Test Parquet metadata read capability on AWID2 filtered dataset
from pathlib import Path
sample_p = Path(r'$baseDir').parent.parent.parent / 'processed' / 'awid2_filtered' / 'reduced_test' / 'features.parquet'
if sample_p.exists():
    meta = pq.read_metadata(sample_p)
    print(f'Parquet Read Verification: OK (Sample rows: {meta.num_rows}, cols: {meta.num_columns})')
else:
    print(f'Parquet sample path not found at {sample_p}')
"@

$depOutput = & $pythonExe -c $depCheckCode 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Error "FATAL: Python dependency check failed:`n$depOutput"
    exit 1
}
Write-Host $depOutput
Write-Host "[PASS] All core dependencies imported and operational."

Write-Host "`n================================================================="
Write-Host "STATUS: ENVIRONMENT INITIALIZATION AND VALIDATION: PASS"
Write-Host "================================================================="
exit 0
