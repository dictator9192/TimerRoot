[CmdletBinding()]
param(
    [string]$Sdk = $(if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }),
    [string]$Jdk = $(if ($env:JAVA_HOME) { $env:JAVA_HOME } else { 'C:\Program Files\Android\Android Studio\jbr' }),
    [string]$Output = (Join-Path $PSScriptRoot 'dist\TimerRoot-3.0.2.apk')
)

# Native tools such as javac write informational notes to stderr. We inspect
# LASTEXITCODE after every invocation instead of turning stderr into a failure.
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
$bt = Join-Path $Sdk 'build-tools\36.0.0'
$androidJar = Join-Path $Sdk 'platforms\android-36\android.jar'
$aapt2 = Join-Path $bt 'aapt2.exe'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
$d8 = Join-Path $bt 'd8.bat'
$javac = Join-Path $Jdk 'bin\javac.exe'
$java = Join-Path $Jdk 'bin\java.exe'
$jar = Join-Path $Jdk 'bin\jar.exe'
$keytool = Join-Path $Jdk 'bin\keytool.exe'

foreach ($tool in @($androidJar, $aapt2, $zipalign, $apksigner, $d8, $javac, $java, $jar, $keytool)) {
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw "Required build tool not found: $tool" }
}

$expectedElf = 'c5f01b2412c4b6fc400a76f30746e6c665fe7fad94abb74b32bca331c0435676'
$asset = Join-Path $root 'assets\timer-arm64'
$assetHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $asset).Hash.ToLowerInvariant()
if ($assetHash -ne $expectedElf) { throw "Embedded ELF hash mismatch: $assetHash" }

$build = Join-Path $root 'build'
if (Test-Path -LiteralPath $build) { Remove-Item -LiteralPath $build -Recurse -Force }
$dirs = @('rescompiled', 'gen', 'classes', 'dex', 'appjar', 'apk')
foreach ($d in $dirs) { New-Item -ItemType Directory -Force -Path (Join-Path $build $d) | Out-Null }
$resZip = Join-Path $build 'res.zip'
$baseApk = Join-Path $build 'apk\base.apk'
$classesDir = Join-Path $build 'classes'
$appJar = Join-Path $build 'appjar\app-classes.jar'
$dexDir = Join-Path $build 'dex'
$unsigned = Join-Path $build 'apk\unsigned.apk'
$aligned = Join-Path $build 'apk\aligned.apk'

Write-Host '[1/7] aapt2 compile/link'
& $aapt2 compile --dir (Join-Path $root 'res') -o $resZip
if ($LASTEXITCODE -ne 0) { throw 'aapt2 compile failed' }
& $aapt2 link -o $baseApk -I $androidJar --manifest (Join-Path $root 'AndroidManifest.xml') `
    --min-sdk-version 26 --target-sdk-version 34 --version-code 32 --version-name 3.0.2 `
    --java (Join-Path $build 'gen') -A (Join-Path $root 'assets') --auto-add-overlay $resZip
if ($LASTEXITCODE -ne 0) { throw 'aapt2 link failed' }

Write-Host '[2/7] javac'
$libs = @(Get-ChildItem -LiteralPath (Join-Path $root 'libs') -Filter '*.jar' | ForEach-Object { $_.FullName })
$sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Recurse -Filter '*.java' | ForEach-Object { $_.FullName })
$cp = ($libs + $androidJar) -join ';'
& $javac -nowarn -encoding UTF-8 -source 8 -target 8 -classpath $cp -d $classesDir @sources
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }

Write-Host '[3/7] app jar + d8'
& $jar cf $appJar -C $classesDir .
if ($LASTEXITCODE -ne 0) { throw 'jar failed' }
$d8Args = @('--release', '--lib', $androidJar, '--min-api', '26', '--output', $dexDir, $appJar) + $libs
& $d8 @d8Args
if ($LASTEXITCODE -ne 0) { throw 'd8 failed' }
if (-not (Test-Path -LiteralPath (Join-Path $dexDir 'classes.dex'))) { throw 'classes.dex missing' }

Write-Host '[4/7] add dex to APK'
Copy-Item -LiteralPath $baseApk -Destination $unsigned
foreach ($dex in Get-ChildItem -LiteralPath $dexDir -Filter 'classes*.dex') {
    & $jar --update --file $unsigned -C $dexDir $dex.Name
    if ($LASTEXITCODE -ne 0) { throw "jar update failed for $($dex.Name)" }
}
& $jar tf $unsigned | Select-String -Pattern '^classes.*\.dex$|^assets/timer-arm64$|^AndroidManifest\.xml$' | ForEach-Object {
    Write-Host ("  entry: {0}" -f $_.Line)
}
if (-not (& $jar tf $unsigned | Select-String -SimpleMatch 'classes.dex')) { throw 'classes.dex is missing from the APK' }

Write-Host '[5/7] zipalign'
& $zipalign -p -f 4 $unsigned $aligned
if ($LASTEXITCODE -ne 0) { throw 'zipalign failed' }

Write-Host '[6/7] sign'
$signing = Join-Path $root 'signing'
$keystore = Join-Path $signing 'timerroot-local-test.p12'
$pass = 'timerroot-local-dev'
if (-not (Test-Path -LiteralPath $keystore)) {
    New-Item -ItemType Directory -Force -Path $signing | Out-Null
    & $keytool -genkeypair -keystore $keystore -storetype PKCS12 -alias timerroot `
        -keyalg RSA -keysize 3072 -validity 10000 -dname 'CN=TimerRoot Local Test, OU=Local Sideload, O=Open Source Research, C=CN' `
        -storepass $pass -keypass $pass -noprompt
    if ($LASTEXITCODE -ne 0) { throw 'keytool failed' }
}
$outDir = Split-Path -Parent ([IO.Path]::GetFullPath($Output))
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
& $apksigner sign --ks $keystore --ks-type PKCS12 --ks-key-alias timerroot `
    --ks-pass "pass:$pass" --key-pass "pass:$pass" --out $Output $aligned
if ($LASTEXITCODE -ne 0) { throw 'apksigner sign failed' }

Write-Host '[7/7] verify'
& $apksigner verify --verbose --print-certs $Output
if ($LASTEXITCODE -ne 0) { throw 'apksigner verify failed' }
$item = Get-Item -LiteralPath $Output
Write-Host ("`nAPK: {0} ({1} bytes)" -f $item.FullName, $item.Length)
Write-Host ("APK SHA256: {0}" -f (Get-FileHash -Algorithm SHA256 -LiteralPath $Output).Hash.ToLowerInvariant())
Write-Host ("Embedded ELF SHA256: {0}" -f $assetHash)
