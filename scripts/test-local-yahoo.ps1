<#
.SYNOPSIS
    Local Phase 3 integration test runner for Personal Yahoo Mail MCP Server.
.DESCRIPTION
    Starts a short-lived local container using an out-of-repo .env file
    (default: $HOME\.secrets\yahoo-mail-mcp\.env), runs tests/test_mcp_integration.py
    with RUN_MCP_INTEGRATION=1 and RUN_LIVE_YAHOO_IMAP=1, and cleans up the container.
    Contains zero secrets and never prints tokens or credentials.
#>
[CmdletBinding()]
param(
    [string]$EnvFile = $(if ($env:YAHOO_MCP_ENV_FILE) { $env:YAHOO_MCP_ENV_FILE } else { Join-Path $HOME ".secrets\yahoo-mail-mcp\.env" }),
    [string]$AgentName = "",
    [int]$Port = 8080,
    [string]$Image = "yahoo-mail-mcp:local",
    [switch]$SkipBuild,
    [switch]$SkipLiveYahoo
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ContainerName = "yahoo-mail-mcp-phase3-test"

if (-not (Test-Path -LiteralPath $EnvFile -PathType Leaf)) {
    Write-Error "Env file not found: $EnvFile`nCopy .env.example to $HOME\.secrets\yahoo-mail-mcp\.env and populate your Yahoo App Password and MCP_BEARER_TOKENS."
    exit 1
}

# Parse MCP_BEARER_TOKENS from the .env file in memory without echoing secret values.
$RawTokensJson = $null
foreach ($Line in Get-Content -LiteralPath $EnvFile) {
    $Trimmed = $Line.Trim()
    if (-not $Trimmed -or $Trimmed.StartsWith("#")) {
        continue
    }
    if ($Trimmed -match "^(?:export\s+)?MCP_BEARER_TOKENS=(.*)$") {
        $Val = $Matches[1].Trim()
        if (($Val.StartsWith("'") -and $Val.EndsWith("'")) -or ($Val.StartsWith('"') -and $Val.EndsWith('"'))) {
            $Val = $Val.Substring(1, $Val.Length - 2)
        }
        $RawTokensJson = $Val
        break
    }
}

if (-not $RawTokensJson) {
    Write-Error "MCP_BEARER_TOKENS was not found in $EnvFile."
    exit 1
}

$TokensObj = $RawTokensJson | ConvertFrom-Json
$AgentProps = @($TokensObj.PSObject.Properties)
if ($AgentProps.Count -eq 0) {
    Write-Error "MCP_BEARER_TOKENS in $EnvFile must define at least one agent token."
    exit 1
}

if ($AgentName) {
    $SelectedProp = $AgentProps | Where-Object { $_.Name -eq $AgentName } | Select-Object -First 1
    if (-not $SelectedProp) {
        Write-Error "Agent '$AgentName' was not found in MCP_BEARER_TOKENS."
        exit 1
    }
    $BearerToken = [string]$SelectedProp.Value
} else {
    $BearerToken = [string]$AgentProps[0].Value
}

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$PythonExe = if (Test-Path -LiteralPath $VenvPython -PathType Leaf) { $VenvPython } else { "python" }

if (-not $SkipBuild) {
    Write-Host "Building image $Image..."
    docker build -t $Image $RepoRoot
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

function Remove-TestContainer {
    param([string]$Name)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $existing = docker ps -a --filter "name=^/${Name}$" --format "{{.ID}}" 2>$null
        if ($existing) {
            docker rm -f $Name 2>$null | Out-Null
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

# Ensure no stale test container remains before starting.
Remove-TestContainer -Name $ContainerName

$ExitCode = 1
try {
    Write-Host "Starting container $ContainerName on 127.0.0.1:${Port}..."
    $null = docker run -d --rm `
        --name $ContainerName `
        --env-file $EnvFile `
        -e "PORT=8080" `
        -p "127.0.0.1:${Port}:8080" `
        $Image
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to start container $ContainerName."
    }

    $BaseUrl = "http://127.0.0.1:${Port}"
    $HealthUrl = "${BaseUrl}/health"
    $Ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        $Running = (docker inspect -f "{{.State.Running}}" $ContainerName 2>$null)
        if ($Running -ne "true") {
            Write-Host "Container exited before becoming healthy. Logs:" -ForegroundColor Red
            docker logs $ContainerName
            throw "Container $ContainerName stopped unexpectedly."
        }
        try {
            $Resp = Invoke-WebRequest -Uri $HealthUrl -Method Get -TimeoutSec 2 -UseBasicParsing
            if ($Resp.StatusCode -eq 200) {
                $Ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }

    if (-not $Ready) {
        Write-Host "Timed out waiting for $HealthUrl. Logs:" -ForegroundColor Red
        docker logs $ContainerName
        throw "Container health check timed out."
    }

    $env:RUN_MCP_INTEGRATION = "1"
    $env:RUN_LIVE_YAHOO_IMAP = $(if ($SkipLiveYahoo) { "0" } else { "1" })
    $env:MCP_INTEGRATION_URL = $BaseUrl
    $env:MCP_INTEGRATION_TOKEN = $BearerToken

    Write-Host "Running Phase 3 integration suite (RUN_LIVE_YAHOO_IMAP=$($env:RUN_LIVE_YAHOO_IMAP))..."
    Push-Location $RepoRoot
    try {
        & $PythonExe -m pytest -v tests/test_mcp_integration.py
        $ExitCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }
} finally {
    Remove-Item Env:RUN_MCP_INTEGRATION -ErrorAction SilentlyContinue
    Remove-Item Env:RUN_LIVE_YAHOO_IMAP -ErrorAction SilentlyContinue
    Remove-Item Env:MCP_INTEGRATION_URL -ErrorAction SilentlyContinue
    Remove-Item Env:MCP_INTEGRATION_TOKEN -ErrorAction SilentlyContinue
    Remove-TestContainer -Name $ContainerName
}

exit $ExitCode
