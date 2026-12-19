<#
Builds CyberWatch for Windows, from the project folder:

    powershell -ExecutionPolicy Bypass -File packaging\build.ps1

The result is dist\CyberWatch, a folder that runs on computers without Python,
and the same in a .zip. With Inno Setup installed there is also an installer.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    $python = Join-Path $root '.venv\Scripts\python.exe'
    if (-not (Test-Path $python)) { $python = 'python' }

    function Invoke-Python {
        & $python @args
        if ($LASTEXITCODE -ne 0) { throw "Failed: python $args" }
    }

    Invoke-Python packaging\make_icon.py build\icons
    Invoke-Python -m PyInstaller packaging\cyberwatch.spec --noconfirm --clean `
        --log-level WARN --distpath dist --workpath build\pyinstaller
    $version = Invoke-Python -c 'import cyberwatch; print(cyberwatch.__version__)'

    $zip = "dist\CyberWatch-$version-windows.zip"
    if (Test-Path $zip) { Remove-Item $zip }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory(
        "$root\dist\CyberWatch", "$root\$zip", 'Optimal', $true)
    Write-Host "Ready: dist\CyberWatch\CyberWatch.exe and $zip"

    $inno = Get-Command iscc -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $inno) {
        $inno = "${env:ProgramFiles(x86)}", $env:ProgramFiles, "$env:LOCALAPPDATA\Programs" |
            ForEach-Object { "$_\Inno Setup 6\ISCC.exe" } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if ($inno) {
        & $inno /Q "/DAppVersion=$version" packaging\windows\cyberwatch.iss
        if ($LASTEXITCODE -ne 0) { throw 'The installer could not be built' }
        Write-Host "Ready: dist\CyberWatch-$version-setup.exe"
    } else {
        Write-Host 'No installer: Inno Setup 6 is not here (https://jrsoftware.org/isinfo.php).'
    }
} finally {
    Pop-Location
}
