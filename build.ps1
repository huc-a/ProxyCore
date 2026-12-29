param([string]$OutputPath='bin/ProxyCore.exe')
$ErrorActionPreference='Stop'
$ws=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if(Test-Path "$ws\Software\go\bin\go.exe"){
    $env:PATH="$ws\Software\go\bin;$env:PATH"
    $env:GOPATH="$ws\Cache\Packages\go"
    $env:GOCACHE="$ws\Cache\Build\ProxyCore\go"
    $env:npm_config_cache="$ws\Cache\Packages\npm"
}
Push-Location $PSScriptRoot
try {
    if(!(Test-Path 'frontend\node_modules\@resvg\resvg-js')){npm.cmd --prefix frontend ci --no-fund --no-audit; if($LASTEXITCODE){throw 'npm ci failed'}}
    node frontend/icon.mjs
    if($LASTEXITCODE){throw 'Icon render failed'}
    go run ./cmd/icon
    if($LASTEXITCODE){throw 'Windows resource build failed'}
    npm.cmd --prefix frontend run build
    if($LASTEXITCODE){throw 'UI build failed'}
    go test -timeout 60s ./...
    if($LASTEXITCODE){throw 'Go tests failed'}
    go build -trimpath -tags production -ldflags '-H windowsgui -s -w' -o $OutputPath .
    if($LASTEXITCODE){throw 'Build failed'}
    $launcher = Join-Path $PSScriptRoot 'bin\ProxyCore.exe'
    $artifact = Get-Item -LiteralPath $OutputPath
    if ($artifact.FullName -ne $launcher) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $launcher) | Out-Null
        $staged = Join-Path (Split-Path -Parent $launcher) ([IO.Path]::GetRandomFileName())
        try {
            Copy-Item -LiteralPath $artifact.FullName -Destination $staged
            if ([IO.File]::Exists($launcher)) {
                [IO.File]::Replace($staged, $launcher, [NullString]::Value)
            } else {
                [IO.File]::Move($staged, $launcher)
            }
        } finally {
            if ([IO.File]::Exists($staged)) { [IO.File]::Delete($staged) }
        }
    }
}finally{Pop-Location}
