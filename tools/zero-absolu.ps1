#Requires -Version 5.1
# ================================
#  ZÉRO ABSOLU — SHELL WINDOWS
#  Modèle receive-only, non intrusif, fail-closed
#  Projet : Supela-Union-Omega (0 USD PMU, souveraineté locale)
# ================================

param(
    [string[]] $Domains = @(
        "clawhub.io",
        "api.clawhub.io",
        "registry.clawhub.io"
    ),
    # Optionnel : IP connues hors-ligne pour règles pare-feu sans requête DNS sortante
    [string[]] $BlockedIPs = @(),
    [switch] $SkipInit
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# --- SECTION 1 : Contexte local (U) ---
# Identité locale : jamais envoyée hors de la machine.
$LocalContext = @{
    UserId    = "JF-LOCAL"
    SystemTag = "SUPELA-K3-OMEGA"
    DataScope = "LOCAL_ONLY"
    Telemetry = "DISABLED"
}

$HostsFile = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"

# --- SECTION 2 : Vérification droits Administrateur ---
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-HostsSinkholeEntry {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Address,
        [Parameter(Mandatory = $true)]
        [string] $Domain
    )

    if ($Domain -notmatch '^[a-zA-Z0-9.-]+$') {
        throw "Nom de domaine invalide : $Domain"
    }

    $escapedAddr = [regex]::Escape($Address)
    $escapedDom  = [regex]::Escape($Domain)
    $pattern     = "^\s*$escapedAddr\s+$escapedDom(?:\s+#.*|\s*)$"

    $lines = if (Test-Path -LiteralPath $HostsFile) {
        @(Get-Content -LiteralPath $HostsFile -ErrorAction Stop)
    } else {
        @()
    }

    if ($lines -match $pattern) {
        Write-Host "[Z0] Entrée hosts déjà présente : $Address $Domain" -ForegroundColor Cyan
        return $true
    }

    $raw = if (Test-Path -LiteralPath $HostsFile) {
        [System.IO.File]::ReadAllText($HostsFile)
    } else {
        ""
    }
    $prefix = if ($raw.Length -gt 0 -and -not $raw.EndsWith("`n")) { "`r`n" } else { "" }
    $entry  = "$prefix$Address $Domain # SUPELA-ZERO-ABSOLU`r`n"
    [System.IO.File]::AppendAllText($HostsFile, $entry, [System.Text.Encoding]::ASCII)
    Write-Host "[Z0] Entrée hosts ajoutée : $Address $Domain" -ForegroundColor Green
    return $true
}

# --- SECTION 3 : Blocage des canaux vers ClawHub (Z0, Z4) — fail-closed, zéro appel réseau ---
function Initialize-ZeroAbsoluteFirewall {
    param(
        [string[]] $TargetDomains = $Domains,
        [string[]] $TargetIPs = $BlockedIPs
    )

    if (-not (Test-IsAdmin)) {
        Write-Host "[ERREUR FATALE] Droits Administrateur requis pour le blocage hosts/NRPT/pare-feu." -ForegroundColor Red
        return $false
    }

    if (-not $TargetDomains -or $TargetDomains.Count -eq 0) {
        Write-Host "[ERREUR FATALE] Aucun domaine cible fourni." -ForegroundColor Red
        return $false
    }

    $allBlocked = $true

    # 1) Sinkhole hosts IPv4 (0.0.0.0) + IPv6 (::) pour CHAQUE domaine (0 requête réseau)
    foreach ($domain in $TargetDomains) {
        try {
            $ok4 = Add-HostsSinkholeEntry -Address "0.0.0.0" -Domain $domain
            $ok6 = Add-HostsSinkholeEntry -Address "::" -Domain $domain
            if (-not ($ok4 -and $ok6)) {
                $allBlocked = $false
            }
        } catch {
            Write-Host "[Z0] Échec écriture hosts pour $domain : $($_.Exception.Message)" -ForegroundColor Red
            $allBlocked = $false
        }

        # 2) Défense en profondeur NRPT (filtrage côté client compatible PowerShell 5.1)
        try {
            $existingNrpt = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Namespace -contains $domain })
            if ($existingNrpt.Count -eq 0) {
                Add-DnsClientNrptRule -Namespace $domain -NameServers @("127.0.0.1") -ErrorAction Stop | Out-Null
                Write-Host "[Z0] Règle NRPT créée : $domain -> 127.0.0.1" -ForegroundColor Green
            } else {
                Write-Host "[Z0] Règle NRPT déjà présente : $domain" -ForegroundColor Cyan
            }
        } catch {
            Write-Host "[Z0] NRPT indisponible pour $domain : $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    # 3) Purge du cache DNS local
    try {
        Clear-DnsClientCache -ErrorAction Stop
    } catch {
        Write-Host "[Z0] Cache DNS non purgé : $($_.Exception.Message)" -ForegroundColor Yellow
    }

    # 4) Règles pare-feu IP optionnelles (IP fournies hors-ligne uniquement ; loopback exclu)
    foreach ($ip in $TargetIPs) {
        $parsedIp = $null
        if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsedIp) -or [System.Net.IPAddress]::IsLoopback($parsedIp)) {
            Write-Host "[Z0] IP ignorée (invalide ou loopback) : $ip" -ForegroundColor Yellow
            continue
        }

        $ruleName = "BLOCK-OUT-CLAWHUB-IP-$ip"
        try {
            $existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
            if (-not $existingRule) {
                New-NetFirewallRule `
                    -DisplayName $ruleName `
                    -Direction Outbound `
                    -Action Block `
                    -RemoteAddress $ip `
                    -Protocol Any `
                    -Profile Any `
                    -Enabled True `
                    -ErrorAction Stop | Out-Null
                Write-Host "[Z0] Règle pare-feu créée : $ruleName" -ForegroundColor Green
            } else {
                Write-Host "[Z0] Règle pare-feu déjà présente : $ruleName" -ForegroundColor Cyan
            }
        } catch {
            Write-Host "[Z0] Échec règle pare-feu pour $ip : $($_.Exception.Message)" -ForegroundColor Red
            $allBlocked = $false
        }
    }

    return $allBlocked
}

# --- SECTION 4 : Shell receive-only (aucune donnée sortante) ---
function Invoke-NonIntrusiveEcho {
    param(
        [Parameter(Mandatory = $true)]
        [string] $EchoPayload
    )

    # Z1 : aucune donnée locale n'est ajoutée au payload
    # Z2 : pas d'identifiant, pas de contexte, pas de timestamp corrélable
    $ProcessedEcho = @{
        Payload  = $EchoPayload
        LocalTag = "NON_INTRUSIVE_ECHO"
        Channel  = "RECEIVE_ONLY"
    }

    Write-Host "[ECHO] Payload reçu (non intrusif) : $($ProcessedEcho.Payload)"
    return $ProcessedEcho
}

# --- SECTION 5 : Journalisation locale uniquement (Z1.3) ---
$LogFile = Join-Path $env:USERPROFILE "zeroabsolu_echo.log"

function Write-LocalEchoLog {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable] $EchoObject
    )

    $line = "[{0}] TAG={1} CHANNEL={2} PAYLOAD={3}" -f `
        (Get-Date).ToString("yyyy-MM-dd HH:mm:ss"), `
        $EchoObject.LocalTag, `
        $EchoObject.Channel, `
        $EchoObject.Payload

    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    Write-Host "[LOG] Écrit localement : $line"
}

# --- SECTION 6 : Initialisation du modèle Zéro Absolu — FAIL-CLOSED ---
if (-not $SkipInit) {
    Write-Host "=== Initialisation du modèle ZÉRO ABSOLU (Windows Shell) ==="

    $blocageReussi = Initialize-ZeroAbsoluteFirewall -TargetDomains $Domains -TargetIPs $BlockedIPs
    if (-not $blocageReussi) {
        Write-Host "[ERREUR FATALE] Blocage ClawHub incomplet : abandon fail-closed, le modèle n'est PAS actif." -ForegroundColor Red
        exit 1
    }

    Write-Host "[INFO] Contexte local : $($LocalContext.SystemTag) / $($LocalContext.DataScope)"
    Write-Host "[INFO] Telemetry : $($LocalContext.Telemetry)"

    $echo = Invoke-NonIntrusiveEcho -EchoPayload "Réponse ClawHub filtrée (non corrélable)"
    Write-LocalEchoLog -EchoObject $echo

    Write-Host "=== Modèle ZÉRO ABSOLU actif : aucun canal sortant vers ClawHub, échos non intrusifs ==="
}
