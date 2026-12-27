$ErrorActionPreference = "Stop"

. "$PSScriptRoot\PS3Crypto.ps1"
. "$PSScriptRoot\ParamPFD.ps1"
. "$PSScriptRoot\PSVResigner.ps1"

while($true) {
    Clear-Host
    Write-Host "========================================="
    Write-Host " PS3 Save Handler                        "
    Write-Host "========================================="
    Write-Host "1 Decrypt PS3 save files                 "
    Write-Host "2 Encrypt PS3 save files and rebuild PFD "
    Write-Host "3 Resign PSV save file                   "
    Write-Host ""
    $choice = (Read-Host "Enter an option").Trim()

    try {
        switch($choice) {
            "1" {
                $dir = (Read-Host "Enter PFD directory").Trim()
                $sfi = (Read-Host "Enter secure file id").Trim()
                [void] [ParamPFD]::new($dir, $sfi).DecryptAllFiles()
                break
            }

            "2" {
                $dir = (Read-Host "Enter PFD directory").Trim()
                $sfi = (Read-Host "Enter secure file id").Trim()
                [void] [ParamPFD]::new($dir, $sfi).Rebuild()
                break
            }

            "3" {
                $path = (Read-Host "Enter PSV path").Trim()
                [void] [PSVResigner]::ResignPSV($path)
                break
            }
        }
    }
    catch {
        Write-Host $_.Exception.Message
    }

    Write-Host ""
    Write-Host "Press R to retry or any other key to exit..."
    $key = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    if($key.VirtualKeyCode -ne 82) { break }
}