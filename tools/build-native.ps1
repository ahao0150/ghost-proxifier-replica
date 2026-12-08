# 重建原生组件（gpp_core_x64.dll / gppctl.exe / gppgw.exe）。
# 用法：powershell -ExecutionPolicy Bypass -File tools\build-native.ps1 [-Mingw D:\tools\winlibs\mingw64]
# 说明：
#   - 需要 MinGW-w64（GCC）+ CMake + Ninja；默认使用本机 D:\tools\winlibs\mingw64。
#   - CMake 在含中文的工程路径下会被 mingw32-make 拒绝，所以复制到纯 ASCII 临时目录构建。
#   - 构建前请先完全退出正在运行的应用（DLL/exe 被占用会导致复制失败）。

param(
    [string]$Mingw = 'D:\tools\winlibs\mingw64',
    [switch]$SkipGateway
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:TEMP ('gpp-native-build-' + [guid]::NewGuid().ToString('N').Substring(0, 8))

if (-not (Test-Path $Mingw)) { throw "找不到 MinGW：$Mingw" }
$env:PATH = (Join-Path $Mingw 'bin') + ';' + $env:PATH
$cmake = Join-Path $Mingw 'bin\cmake.exe'

Get-Process GhostProxifier,electron -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -like "$root*" } |
    ForEach-Object { throw "请先退出正在运行的应用：$($_.Path)" }

Write-Host "复制源码到 $work"
New-Item -ItemType Directory -Force $work | Out-Null
Copy-Item (Join-Path $root 'native') $work -Recurse

& $cmake -S $work -B (Join-Path $work 'build') -G Ninja -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE -ne 0) { throw 'CMake 配置失败' }

$targets = if ($SkipGateway) { @('gpp_core', 'gppctl') } else { @('gpp_core', 'gppctl', 'gppgw') }
& $cmake --build (Join-Path $work 'build') --target $targets -j 8
if ($LASTEXITCODE -ne 0) { throw '编译失败' }

$bin = Join-Path $root 'native\bin'
Copy-Item (Join-Path $work 'bin\gpp_core_x64.dll') $bin -Force
Copy-Item (Join-Path $work 'bin\gppctl.exe') $bin -Force
if (-not $SkipGateway) {
    Copy-Item (Join-Path $work 'bin\gppgw.exe') $bin -Force
    Copy-Item (Join-Path $work 'bin\windivert') $bin -Recurse -Force
    Copy-Item (Join-Path $work 'bin\gw') $bin -Recurse -Force
}
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "完成：$bin"
