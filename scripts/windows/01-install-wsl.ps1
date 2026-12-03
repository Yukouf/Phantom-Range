# Phantom Range - phase 1 : installe WSL2 + Ubuntu 24.04 (a lancer dans un PowerShell administrateur).
# Un redemarrage de Windows peut etre demande a la fin.
$ErrorActionPreference = "Stop"

# Ressources de la VM WSL2 : 24 Go de RAM sur 32, le reste pour Windows.
$wslconfig = @"
[wsl2]
memory=24GB
swap=8GB
processors=12
"@
$path = Join-Path $env:USERPROFILE ".wslconfig"
if (-not (Test-Path $path)) {
    Set-Content -Path $path -Value $wslconfig -Encoding ascii
    Write-Host "Ecrit : $path"
} else {
    Write-Host "$path existe deja, je n'y touche pas."
}

wsl --install -d Ubuntu-24.04 --no-launch
# $ErrorActionPreference ne s'applique pas aux .exe : on verifie le code retour a la main.
if ($LASTEXITCODE -ne 0) {
    Write-Host "ECHEC de wsl --install (code $LASTEXITCODE). Voir docs/JOURNAL.md ou installer le MSI WSL a la main."
    exit $LASTEXITCODE
}
Write-Host "Si Windows le demande, redemarre, puis lance 'wsl -d Ubuntu-24.04' pour creer ton utilisateur Linux."
