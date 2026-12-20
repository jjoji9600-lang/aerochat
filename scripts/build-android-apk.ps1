# AeroChat Android 一键打包脚本（纯 Android SDK aapt2 + javac + d8 + zipalign + apksigner，零 Gradle 依赖）
# 使用方式：先通过 cargo-ndk 交叉编译 libaerochat_android.so，再执行 .\scripts\build-android-apk.ps1

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$Sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }

# 自动探测 build-tools（优先 36.0.0，否则取最新可用版本）
$BuildTools = Join-Path $Sdk "build-tools\36.0.0"
if (-not (Test-Path $BuildTools)) {
    $latestBt = Get-ChildItem (Join-Path $Sdk "build-tools") -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $latestBt) { throw "未在 $Sdk\build-tools 中找到 Android Build-Tools" }
    $BuildTools = $latestBt.FullName
}

# 自动探测 android.jar（优先 android-36，否则取最新可用版本）
$AndroidJar = Join-Path $Sdk "platforms\android-36\android.jar"
if (-not (Test-Path $AndroidJar)) {
    $latestPlat = Get-ChildItem (Join-Path $Sdk "platforms") -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $latestPlat) { throw "未在 $Sdk\platforms 中找到 Android SDK Platform" }
    $AndroidJar = Join-Path $latestPlat.FullName "android.jar"
}

$JavaHome = if ($env:JAVA_HOME) { $env:JAVA_HOME } else { Join-Path $env:USERPROFILE ".jdks\temurin-21" }
$Javac = if (Test-Path (Join-Path $JavaHome "bin\javac.exe")) { Join-Path $JavaHome "bin\javac.exe" } else { (Get-Command javac).Source }
$Keytool = if (Test-Path (Join-Path $JavaHome "bin\keytool.exe")) { Join-Path $JavaHome "bin\keytool.exe" } else { (Get-Command keytool).Source }

$Aapt2 = Join-Path $BuildTools "aapt2.exe"
$D8 = Join-Path $BuildTools "d8.bat"
$Zipalign = Join-Path $BuildTools "zipalign.exe"
$Apksigner = Join-Path $BuildTools "apksigner.bat"

$SoPath = Join-Path $ProjectRoot "target\aarch64-linux-android\release\libaerochat_android.so"
if (-not (Test-Path $SoPath)) {
    throw "未找到交叉编译后的 Rust 安卓库: $SoPath`n请先执行 cargo ndk -t arm64-v8a build --release -p aerochat-android"
}

$Work = Join-Path $ProjectRoot "target\android-build"
if (Test-Path $Work) { Remove-Item $Work -Recurse -Force }
New-Item -ItemType Directory -Force -Path "$Work\res_flat", "$Work\gen", "$Work\classes", "$Work\dex", "$Work\apk_stage\lib\arm64-v8a" | Out-Null

# 复制 128x128 图标至 Android drawable（若桌面端图标尚在生成则短暂等待，若仍未就绪则保留现有图标或自动生成占位图标）
$DrawableDir = Join-Path $ProjectRoot "android\res\drawable"
New-Item -ItemType Directory -Force -Path $DrawableDir | Out-Null
$SrcIcon = Join-Path $ProjectRoot "crates\aerochat-desktop\icons\128x128.png"
$DstIcon = Join-Path $DrawableDir "ic_launcher.png"

if (-not (Test-Path $SrcIcon)) {
    Write-Host "提示：暂未发现 $SrcIcon，等待最多 3 秒检查图标生成..." -ForegroundColor Yellow
    for ($i = 0; $i -lt 6; $i++) {
        Start-Sleep -Milliseconds 500
        if (Test-Path $SrcIcon) { break }
    }
}

if (Test-Path $SrcIcon) {
    Copy-Item $SrcIcon $DstIcon -Force
    Write-Host "已同步应用图标：$SrcIcon -> $DstIcon" -ForegroundColor DarkGray
} elseif (Test-Path $DstIcon) {
    Write-Host "跳过图标复制：保留已有 $DstIcon" -ForegroundColor Yellow
} else {
    Write-Host "未找到桌面端图标，自动生成默认 128x128 蓝色占位图标..." -ForegroundColor Yellow
    python -c "
import struct, zlib
w, h = 128, 128
raw = bytearray()
for y in range(h):
    raw.append(0)
    for x in range(w):
        dx, dy = x - 64, y - 64
        inside = (dx*dx + dy*dy) <= 56*56
        if inside:
            raw.extend((14, 165, 233, 255))
        else:
            raw.extend((11, 17, 32, 255))
def chunk(tag, data):
    return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)
png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(bytes(raw), 9)) + chunk(b'IEND', b'')
open(r'$DstIcon', 'wb').write(png)
"
}

Write-Host "[1/6] 使用 aapt2 编译并链接 Android 资源与 Manifest..." -ForegroundColor Cyan
& $Aapt2 compile --dir (Join-Path $ProjectRoot "android\res") -o "$Work\res.zip"
& $Aapt2 link "$Work\res.zip" `
    -I $AndroidJar `
    --manifest (Join-Path $ProjectRoot "android\AndroidManifest.xml") `
    --java "$Work\gen" `
    --min-sdk-version 28 `
    --target-sdk-version 35 `
    -o "$Work\base.apk"

Write-Host "[2/6] 使用 javac (JDK) 编译 Java 源码..." -ForegroundColor Cyan
$JavaFiles = Get-ChildItem (Join-Path $ProjectRoot "android\src"), "$Work\gen" -Recurse -Filter "*.java" | Select-Object -ExpandProperty FullName
& $Javac --release 11 -encoding UTF-8 -classpath $AndroidJar -d "$Work\classes" $JavaFiles

Write-Host "[3/6] 使用 d8 转换为 classes.dex..." -ForegroundColor Cyan
$ClassFiles = Get-ChildItem "$Work\classes" -Recurse -Filter "*.class" | Select-Object -ExpandProperty FullName
& $D8 --min-api 28 --lib $AndroidJar --output "$Work\dex" $ClassFiles

Write-Host "[4/6] 合并 DEX 与 Rust arm64-v8a 动态库至 APK..." -ForegroundColor Cyan
Copy-Item "$Work\base.apk" "$Work\unaligned.apk" -Force
Copy-Item "$Work\dex\classes.dex" "$Work\apk_stage\classes.dex" -Force
Copy-Item $SoPath "$Work\apk_stage\lib\arm64-v8a\libaerochat_android.so" -Force

# 使用 Python zipfile 确保 lib/*.so 以 ZIP_STORED（不压缩）写入，满足 Android 11+ 原生库页对齐加载规范
python -c "
import zipfile
apk = r'$Work\unaligned.apk'
dex = r'$Work\apk_stage\classes.dex'
so  = r'$Work\apk_stage\lib\arm64-v8a\libaerochat_android.so'
with zipfile.ZipFile(apk, 'a') as zf:
    zf.write(dex, 'classes.dex', compress_type=zipfile.ZIP_DEFLATED)
    zf.write(so, 'lib/arm64-v8a/libaerochat_android.so', compress_type=zipfile.ZIP_STORED)
"

Write-Host "[5/6] 执行 zipalign 4KB 页对齐..." -ForegroundColor Cyan
& $Zipalign -p -f -v 4 "$Work\unaligned.apk" "$Work\aligned.apk" | Out-Null

Write-Host "[6/6] 生成签名密钥并执行 APK v2/v3 签名与验签..." -ForegroundColor Cyan
$Keystore = Join-Path $ProjectRoot "target\aerochat-local-sign.jks"
if (-not (Test-Path $Keystore)) {
    & $Keytool -genkeypair -v -keystore $Keystore -alias aerochat `
        -keyalg RSA -keysize 2048 -validity 10000 `
        -storepass aerochat_local_dev -keypass aerochat_local_dev `
        -dname "CN=AeroChat, OU=Local, O=AeroChat, L=Local, S=Local, C=CN" | Out-Null
}

$ReleaseDir = Join-Path $ProjectRoot "release"
New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null
$OutApk = Join-Path $ReleaseDir "AeroChat-arm64.apk"

& $Apksigner sign --ks $Keystore --ks-key-alias aerochat `
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true `
    --ks-pass pass:aerochat_local_dev --key-pass pass:aerochat_local_dev `
    --out $OutApk "$Work\aligned.apk"

& $Apksigner verify --verbose $OutApk
$SizeMB = [Math]::Round((Get-Item $OutApk).Length / 1MB, 2)
Write-Host "`nAeroChat 安卓 APK 构建完成：$OutApk ($SizeMB MB)" -ForegroundColor Green
