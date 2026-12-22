#Requires -Version 5.1
# Export provider templates only. No event log records are read.
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $Root 'data\exports'
New-Item -Path $OutDir -ItemType Directory -Force | Out-Null
$Destination = Join-Path $OutDir ('Windows-Events-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.jsonl')
$Writer = [System.IO.StreamWriter]::new($Destination, $false, [System.Text.UTF8Encoding]::new($false))
$ProviderErrors = @()
$Skipped = 0
$Written = 0
$Missing = 0
$Seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
try {
    Get-WinEvent -ListProvider '*' -ErrorAction SilentlyContinue -ErrorVariable +ProviderErrors | ForEach-Object {
        $Provider = $_
        try { $Rows = $Provider.Events } catch { $Skipped++; $Rows = @() }
        foreach ($Row in $Rows) {
            try {
                $Id = [long]$Row.Id
                if ($Id -lt 0 -or $Id -gt 65535) { $Skipped++; continue }
                $Version = [int]$Row.Version
                $Channel = [string]$Row.LogLink.LogName
                $Key = "$($Provider.Name)|$Version|$Id|$Channel"
                if (-not $Seen.Add($Key)) { continue }
                $Description = ''
                try { $Description = [string]$Row.Description } catch {}
                if (-not $Description) { $Missing++ }
                $Fields = @()
                try {
                    $Fields = @([regex]::Matches([string]$Row.Template, '<data\s+[^>]*?name\s*=\s*["'']([^"'']+)["'']') | ForEach-Object { $_.Groups[1].Value })
                } catch {}
                $Line = [ordered]@{provider=$Provider.Name;id=$Id;version=$Version;channel=$Channel;description=$Description;fields=$Fields} | ConvertTo-Json -Depth 3 -Compress
            } catch { $Skipped++; continue }
            $Writer.WriteLine($Line)
            $Written++
        }
    }
} finally { $Writer.Dispose() }
Write-Host "Rows $Written / missing descriptions $Missing / skipped $Skipped / provider errors $($ProviderErrors.Count)"
Write-Host $Destination
if ($Written -eq 0) { throw 'Empty export' }
python -I -B (Join-Path $Root 'kb.py') import-windows $Destination
if ($LASTEXITCODE -ne 0) { throw 'Import failed' }
