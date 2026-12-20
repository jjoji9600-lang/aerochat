# AeroChat Windows 一键构建正式交付版脚本（同步产出单文件桌面端 AeroChat.exe 与独立服务端 aerochat-server.exe）
# 使用方式：在 PowerShell 中执行 .\scripts\build-release.ps1

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

# 若当前环境未将 MSVC link.exe 加入 PATH，自动探测并注入 VS2022 BuildTools 与 Windows SDK
function Ensure-MsvcEnv {
    if (Get-Command "link.exe" -ErrorAction SilentlyContinue) {
        return
    }
    $vsRoots = @(
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools",
        "C:\Program Files\Microsoft Visual Studio\2022\Community",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
    )
    foreach ($root in $vsRoots) {
        $msvcBase = Join-Path $root "VC\Tools\MSVC"
        if (Test-Path $msvcBase) {
            $latestMsvc = Get-ChildItem $msvcBase -Directory | Sort-Object Name -Descending | Select-Object -First 1
            $sdkBase = "C:\Program Files (x86)\Windows Kits\10"
            $latestSdk = Get-ChildItem (Join-Path $sdkBase "Lib") -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
            if ($latestMsvc -and $latestSdk) {
                $m = $latestMsvc.FullName
                $sv = $latestSdk.Name
                $env:PATH = "$m\bin\Hostx64\x64;$sdkBase\bin\$sv\x64;$env:PATH"
                $env:LIB = "$m\lib\x64;$sdkBase\Lib\$sv\um\x64;$sdkBase\Lib\$sv\ucrt\x64"
                $env:INCLUDE = "$m\include;$sdkBase\Include\$sv\ucrt;$sdkBase\Include\$sv\um;$sdkBase\Include\$sv\shared"
                Write-Host "已自动加载 MSVC ($($latestMsvc.Name)) 与 Windows SDK ($sv)" -ForegroundColor DarkGray
                return
            }
        }
    }
}

Ensure-MsvcEnv

Write-Host "[1/3] 运行全量 Rust 单元测试与端到端集成测试..." -ForegroundColor Cyan
cargo test --workspace

Write-Host "[2/3] 编译 Release 单文件二进制（AeroChat.exe + aerochat-server.exe）..." -ForegroundColor Cyan
cargo build --release --workspace

Write-Host "[3/3] 打包交付物至 release\ 目录并修复 Windows 完整性级别..." -ForegroundColor Cyan
$ReleaseDir = Join-Path $ProjectRoot "release"
New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null

$Artifacts = @(
    @{ Src = "target\release\AeroChat.exe"; Dst = "AeroChat.exe" },
    @{ Src = "target\release\aerochat-server.exe"; Dst = "aerochat-server.exe" }
)

foreach ($item in $Artifacts) {
    $srcPath = Join-Path $ProjectRoot $item.Src
    $dstPath = Join-Path $ReleaseDir $item.Dst
    if (-not (Test-Path $srcPath)) {
        throw "未找到构建产物：$srcPath"
    }
    Copy-Item -Path $srcPath -Destination $dstPath -Force
    # 恢复标准 Medium 完整性级别，防止受限上下文编译产物双击被拦截或 WebView2 闪退
    icacls $srcPath /setintegritylevel Medium | Out-Null
    icacls $dstPath /setintegritylevel Medium | Out-Null
    $sizeMB = [Math]::Round((Get-Item $dstPath).Length / 1MB, 2)
    Write-Host ("  ✔ {0} ({1} MB)" -f $dstPath, $sizeMB) -ForegroundColor Green
}

Write-Host "`nAeroChat 正式交付版构建完成！" -ForegroundColor Cyan
