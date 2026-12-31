[CmdletBinding()]
param(
    [string]$TenantId = "78c0a238-0d2e-4721-a2c2-e46ef9b2568d",
    [string]$ClientId = "8ae42ce9-cbac-4b5a-acd1-c979f5d441ae",
    [SecureString]$ClientSecret,
    [string]$Query = "print test=1"
)

$ErrorActionPreference = "Stop"

if (-not $ClientSecret) {
    $ClientSecret = Read-Host "Enter the temporary client secret" -AsSecureString
}

$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ClientSecret)
try {
    $plainSecret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

try {
    $tokenResponse = Invoke-RestMethod `
        -Method Post `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -ContentType "application/x-www-form-urlencoded" `
        -Body @{
            grant_type = "client_credentials"
            client_id = $ClientId
            client_secret = $plainSecret
            scope = "https://graph.microsoft.com/.default"
        } `
        -TimeoutSec 60

    $token = $tokenResponse.access_token
    $segment = $token.Split('.')[1].Replace('-', '+').Replace('_', '/')
    $segment += '=' * ((4 - ($segment.Length % 4)) % 4)
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($segment)) | ConvertFrom-Json

    $roles = @($claims.roles)
    if ($roles -notcontains "ThreatHunting.Read.All" -and $roles -notcontains "ThreatHunting.ReadWrite.All") {
        throw "The token lacks ThreatHunting.Read.All. Token roles: $($roles -join ', ')."
    }

    $expires = ([DateTimeOffset]::FromUnixTimeSeconds([int64]$claims.exp)).UtcDateTime.ToString("o")
    Write-Output "Token valid for ThreatHunting.Read.All until $expires."

    $body = @{ Query = $Query } | ConvertTo-Json -Compress
    $response = Invoke-RestMethod `
        -Method Post `
        -Uri "https://graph.microsoft.com/v1.0/security/runHuntingQuery" `
        -Headers @{
            Authorization = "Bearer $token"
            Accept = "application/json"
        } `
        -ContentType "application/json" `
        -Body $body `
        -TimeoutSec 300

    $response | ConvertTo-Json -Depth 10 -Compress
}
catch {
    $statusCode = if ($_.Exception.Response) { $_.Exception.Response.StatusCode } else { $null }
    $details = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
    throw "Defender Advanced Hunting test failed. Status: $statusCode. Response: $details"
}
finally {
    $plainSecret = $null
}
