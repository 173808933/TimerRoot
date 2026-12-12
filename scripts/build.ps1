# Builds/signs with the Android SDK and a cached or explicitly supplied Kotlin compiler.
# The script does not invoke Gradle or download Maven artifacts.
#
#   git clone https://github.com/RikkaApps/Shizuku-API
#   scripts/build.ps1 -Sdk "$env:LOCALAPPDATA\Android\Sdk" -ShizukuApi ..\Shizuku-API
#
# Produces build/TimerRoot.apk.
param(
    [string]$Sdk = "$env:LOCALAPPDATA\Android\Sdk",
    [string]$ShizukuApi = "",
    [string]$Out = "",
    # 留空 = 自动选本机 SDK 里最高的 build-tools / platform
    [string]$BuildTools = "",
    [string]$Platform = "",
    # 设备端 OTA/boot.img 推导必需的 Kotlin 编译器；留空 = 自动从 Gradle 缓存找。
    [string]$KotlinCompiler = "",
    [string]$KotlinHome = ""
)

# 5.1 的坑：native 程序（javac / kotlinc）把 warning 写到 stderr，PowerShell 会
# 先把 stderr 变成 ErrorRecord，在 'Stop' 下直接终止整个脚本（aapt2/d8 全不跑）。
# 关键步骤都有 $LASTEXITCODE 校验，所以这里降成 Continue，只靠退出码判成败。
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
# 产品版本只从 version.properties 读取，脚本不接受版本覆盖参数。
$versionFile = Join-Path $root 'version.properties'
if (-not (Test-Path $versionFile)) { throw "Fixed version file not found: $versionFile" }
$versionProperties = @{}
foreach ($line in Get-Content $versionFile) {
    if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$') {
        $versionProperties[$matches[1]] = $matches[2]
    }
}
$VersionName = $versionProperties['VERSION_NAME']
if ($VersionName -ne '1.0.0' -or $versionProperties['VERSION_CODE'] -ne '100') {
    throw 'TimerRoot product version is fixed at 1.0.0 (versionCode 100).'
}
$VersionCode = 100
# app/libs 下的 jar：kotlinc / javac 编译期要用，d8 也要打进 dex
$libJars = @(Get-ChildItem (Join-Path $root 'app/libs') -Filter '*.jar' -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName })
if (-not $Out) { $Out = Join-Path $root 'build' }
if (-not (Test-Path $Sdk)) { throw "Android SDK not found at $Sdk (pass -Sdk)" }

# build-tools：取版本号最大的那个（目录名形如 36.0.0 / 37.0.0）
if (-not $BuildTools) {
    $cand = Get-ChildItem (Join-Path $Sdk 'build-tools') -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName 'aapt2.exe') } |
        Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } }
    if (-not $cand) { throw "no usable build-tools under $Sdk\build-tools" }
    $BuildTools = $cand[-1].Name
}
$bt = Join-Path $Sdk "build-tools/$BuildTools"

# platform：取有 android.jar + framework.aidl 的最高版本
# （android-36 / android-37.2 这类名字，按数字排序）
if (-not $Platform) {
    $cand = Get-ChildItem (Join-Path $Sdk 'platforms') -Directory -ErrorAction SilentlyContinue |
        Where-Object {
            (Test-Path (Join-Path $_.FullName 'android.jar')) -and
            (Test-Path (Join-Path $_.FullName 'framework.aidl'))
        } |
        Sort-Object { $n = $_.Name -replace '^android-', ''; try { [double]$n } catch { 0 } }
    if (-not $cand) {
        throw "no platform with android.jar + framework.aidl under $Sdk\platforms " +
              "(install one, e.g. platforms;android-36)"
    }
    $Platform = $cand[-1].Name
}
$platformDir = Join-Path $Sdk "platforms/$Platform"
$androidJar = Join-Path $platformDir 'android.jar'
$framework = Join-Path $platformDir 'framework.aidl'
Write-Host "using build-tools $BuildTools, platform $Platform"
$aidlExe = Join-Path $bt 'aidl.exe'
$d8 = Join-Path $bt 'd8.bat'
$aapt2 = Join-Path $bt 'aapt2.exe'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
$jar = Join-Path (Split-Path (Get-Command javac).Source -Parent) 'jar.exe'

if (-not $ShizukuApi) {
    $ShizukuApi = Join-Path $root '..\Shizuku-API'
}
if (-not (Test-Path $ShizukuApi)) {
    throw "Shizuku-API not found at $ShizukuApi (git clone https://github.com/RikkaApps/Shizuku-API)"
}
if (-not (Test-Path (Join-Path $root 'app/src/main/assets/timer'))) {
    throw ("app/src/main/assets/timer is missing. Either restore the committed one " +
           "(git checkout -- app/src/main/assets/timer) or rebuild it from " +
           "native/timer.c with native/build.sh")
}

$work = Join-Path $Out 'work'
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
$src = Join-Path $work 'src'
$gen = Join-Path $work 'gen'
$classes = Join-Path $work 'classes'
$dex = Join-Path $work 'dex'
New-Item -ItemType Directory -Force -Path $src, $gen, $classes, $dex | Out-Null

# The standalone builder has no Gradle BuildConfig task; generate the same constants.
$buildConfigDir = Join-Path $gen 'com/kpgc/timerroot'
New-Item -ItemType Directory -Force -Path $buildConfigDir | Out-Null
@"
package com.kpgc.timerroot;
public final class BuildConfig {
    public static final boolean DEBUG = false;
    public static final String APPLICATION_ID = "com.kpgc.timerroot";
    public static final String BUILD_TYPE = "standalone";
    public static final int VERSION_CODE = $VersionCode;
    public static final String VERSION_NAME = "$VersionName";
    private BuildConfig() {}
}
"@ | Set-Content (Join-Path $buildConfigDir 'BuildConfig.java') -Encoding ascii

# Shizuku API + provider sources
Copy-Item (Join-Path $ShizukuApi 'api/src/main/java/*') $src -Recurse -Force
Copy-Item (Join-Path $ShizukuApi 'shared/src/main/java/*') $src -Recurse -Force
Copy-Item (Join-Path $ShizukuApi 'provider/src/main/java/*') $src -Recurse -Force
New-Item -ItemType Directory -Force -Path (Join-Path $work 'aidl') | Out-Null
Copy-Item (Join-Path $ShizukuApi 'aidl/src/main/aidl/*') (Join-Path $work 'aidl') -Recurse -Force
Copy-Item (Join-Path $root 'app/src/main/java/*') $src -Recurse -Force

# androidx.annotation stubs (the API only uses the annotations)
$stub = Join-Path $work 'stubs/androidx/annotation'
New-Item -ItemType Directory -Force -Path $stub | Out-Null
@'
package androidx.annotation;
import java.lang.annotation.*;
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.METHOD, ElementType.PARAMETER, ElementType.FIELD, ElementType.LOCAL_VARIABLE, ElementType.TYPE_USE})
public @interface NonNull {}
'@ | Set-Content (Join-Path $stub 'NonNull.java') -Encoding ascii
@'
package androidx.annotation;
import java.lang.annotation.*;
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.METHOD, ElementType.PARAMETER, ElementType.FIELD, ElementType.LOCAL_VARIABLE, ElementType.TYPE_USE})
public @interface Nullable {}
'@ | Set-Content (Join-Path $stub 'Nullable.java') -Encoding ascii
@'
package androidx.annotation;
import java.lang.annotation.*;
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.CONSTRUCTOR, ElementType.FIELD, ElementType.PACKAGE})
public @interface RestrictTo { Scope[] value(); enum Scope { LIBRARY, LIBRARY_GROUP, LIBRARY_GROUP_PREFIX, TESTS, SUBCLASSES } }
'@ | Set-Content (Join-Path $stub 'RestrictTo.java') -Encoding ascii

# The API uses android.util.ArraySet (hidden); swap it for a HashSet.
$remote = Join-Path $src 'rikka/shizuku/ShizukuRemoteProcess.java'
$text = Get-Content $remote -Raw
$text = $text -replace 'import android\.util\.ArraySet;\r?\n', ''
$text = $text.Replace('new ArraySet<>()', 'new java.util.HashSet<>()')
Set-Content $remote -Value $text -NoNewline

# AIDL
foreach ($dir in @((Join-Path $work 'aidl'), (Join-Path $root 'app/src/main/aidl'))) {
    Get-ChildItem $dir -Recurse -Filter '*.aidl' | ForEach-Object {
        & $aidlExe "-I$dir" "-I$platformDir" "-p$framework" "-o$gen" $_.FullName
    }
}

# ---- Kotlin（设备端 OTA/boot.img 推导，完整 APK 必需） --------------------------
$ktSrc = Join-Path $root 'app/src/main/kotlin'
$kclasses = Join-Path $work 'kclasses'
$kotlinStdlib = ""
if (-not (Test-Path $ktSrc)) {
    throw "Kotlin sources not found at $ktSrc; refusing to build an APK without OTA parsing."
} else {
    $m2 = Join-Path $env:USERPROFILE '.gradle\caches\modules-2\files-2.1'
    # -Filter 只认 * 和 ?（不支持 [0-9]），所以先用 *.jar 取再按 -like 过滤
    function Pick-Jar([string]$dir, [string]$pattern) {
        if (-not (Test-Path $dir)) { return "" }
        $f = Get-ChildItem $dir -Recurse -Filter '*.jar' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like $pattern } |
            Sort-Object LastWriteTime | Select-Object -Last 1
        if ($f) { return $f.FullName } else { return "" }
    }

    $kcJar = ""
    if ($KotlinCompiler) {
        $kcJar = $KotlinCompiler
    } elseif ($KotlinHome) {
        $kcJar = Join-Path $KotlinHome 'lib/kotlin-compiler.jar'
    } else {
        $kcRoot = Join-Path $m2 'org.jetbrains.kotlin\kotlin-compiler-embeddable'
        if (Test-Path $kcRoot) {
            $kver = (Get-ChildItem $kcRoot -Directory |
                Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } |
                Select-Object -Last 1).Name
            $kcJar = Pick-Jar (Join-Path $kcRoot $kver) "kotlin-compiler-embeddable-*.jar"
            $kotlinStdlib = Pick-Jar (Join-Path $m2 "org.jetbrains.kotlin\kotlin-stdlib\$kver") "kotlin-stdlib-*.jar"
        }
    }
    if ($kcJar -and -not $kotlinStdlib) {
        $kotlinStdlib = Pick-Jar (Join-Path $m2 'org.jetbrains.kotlin\kotlin-stdlib') 'kotlin-stdlib-*.jar'
    }
    # 去掉 -jdk / -sources 这类孪生 jar，避免匹配错
    if ($kotlinStdlib -match '(sources|javadoc)') { $kotlinStdlib = "" }

    if (-not $kcJar -or -not $kotlinStdlib) {
        throw "Kotlin compiler/stdlib not found; refusing to build an APK without OTA parsing. Pass -KotlinCompiler <compiler-embeddable.jar> or -KotlinHome <kotlinc dir>, or use .\gradlew.bat :app:assembleDebug."
    } else {
        $coroutines = Pick-Jar (Join-Path $m2 'org.jetbrains.kotlinx\kotlinx-coroutines-core-jvm') 'kotlinx-coroutines-core-jvm-*.jar'
        $trove = Pick-Jar (Join-Path $m2 'org.jetbrains.intellij.deps\trove4j') 'trove4j-*.jar'
        $anno = Pick-Jar (Join-Path $m2 'org.jetbrains\annotations') 'annotations-[0-9]*.jar'
        $javaExe = Join-Path (Split-Path (Get-Command javac).Source -Parent) 'java.exe'
        $compilerCp = (@($kcJar, $kotlinStdlib, $coroutines, $trove, $anno) |
            Where-Object { $_ }) -join ';'
        # libJars 在上面统一算过（javac 也要用）
        $refCp = (@($kotlinStdlib, $anno) + $libJars | Where-Object { $_ }) -join ';'
        New-Item -ItemType Directory -Force -Path $kclasses | Out-Null
        Write-Host "kotlinc: $([System.IO.Path]::GetFileName($kcJar))"
        # kotlinc 的 warning 走 stderr；PowerShell 5.1 即使加了 2>&1，也会先把
        # native stderr 变成 ErrorRecord，在 $ErrorActionPreference='Stop' 下直接
        # 终止整个脚本（后面 aapt2/d8 全不跑，APK 不生成）。这里把 EAP 临时降到
        # Continue，跑完立刻恢复；真失败仍由 $LASTEXITCODE 判定。
        $__eap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        (& $javaExe -cp $compilerCp org.jetbrains.kotlin.cli.jvm.K2JVMCompiler `
            -no-stdlib -no-reflect -classpath $refCp -d ($kclasses -replace '\\', '/') `
            ($ktSrc -replace '\\', '/') 2>&1) | ForEach-Object { Write-Host "  $_" }
        $__kc = $LASTEXITCODE
        $ErrorActionPreference = $__eap
        if ($__kc -ne 0) { throw "kotlinc failed" }
    }
}

# resources + manifest (must run BEFORE javac so aapt2 link generates R.java into $gen)
$resZip = Join-Path $work 'res.zip'
$base = Join-Path $work 'base.apk'
& $aapt2 compile --dir (Join-Path $root 'app/src/main/res') -o $resZip
& $aapt2 link -o $base -I $androidJar --manifest (Join-Path $root 'app/src/main/AndroidManifest.xml') `
    -A (Join-Path $root 'app/src/main/assets') --min-sdk-version 29 --target-sdk-version 29 `
    --version-code $VersionCode --version-name $VersionName --java ($gen -replace '\\', '/') $resZip
if ($LASTEXITCODE -ne 0) { throw "aapt2 failed" }

# javac
$sources = Get-ChildItem $src, $gen, (Join-Path $work 'stubs') -Recurse -Filter '*.java' |
    ForEach-Object { $_.FullName -replace '\\', '/' }
$argfile = Join-Path $work 'sources.txt'
$sources | Set-Content $argfile -Encoding ascii
$javaCp = (@($androidJar) + $libJars) -join ';'
if ($kclasses -and (Test-Path $kclasses)) { $javaCp = $javaCp + ';' + $kclasses }
& javac -encoding UTF-8 -source 11 -target 11 -nowarn -classpath $javaCp -d ($classes -replace '\\', '/') "@$argfile"
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

# d8
$classFiles = @(Get-ChildItem $classes -Recurse -Filter '*.class')
if (Test-Path $kclasses) {
    $classFiles += @(Get-ChildItem $kclasses -Recurse -Filter '*.class')
}
$classFiles = $classFiles | ForEach-Object { $_.FullName -replace '\\', '/' }
$classArg = Join-Path $work 'classes.txt'
$classFiles | Set-Content $classArg -Encoding ascii
$d8Inputs = @("--lib", $androidJar, "--min-api", "30",
    "--output", ($dex -replace '\\', '/'), "@$classArg")
if ($kotlinStdlib) { $d8Inputs += $kotlinStdlib }   # 运行期要 stdlib，直接打进 dex
foreach ($j in $libJars) { $d8Inputs += $j }       # commons-compress 等运行期依赖
& $d8 @d8Inputs
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

# dex + align + sign
$unsigned = Join-Path $work 'unsigned.apk'
$aligned = Join-Path $work 'aligned.apk'
Copy-Item $base $unsigned -Force
& $jar uf $unsigned -C $dex classes.dex

# native libs: app/src/main/jniLibs/<abi>/*.so -> lib/<abi>/*.so
# libadb 的 SPAKE2 走 JNI（Spake2Context 全是 native 方法），少了 .so
# 配对会在 allocNewContext 处 UnsatisfiedLinkError
$jniLibs = Join-Path $root 'app/src/main/jniLibs'
if (Test-Path $jniLibs) {
    $stage = Join-Path $work 'libstage'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'lib') | Out-Null
    Copy-Item (Join-Path $jniLibs '*') (Join-Path $stage 'lib') -Recurse -Force
    & $jar uf $unsigned -C $stage 'lib'
    if ($LASTEXITCODE -ne 0) { throw "jar uf lib failed" }
}

& $zipalign -f -p 4 $unsigned $aligned

# Keep the signing key outside build/ so every rebuild stays upgrade-compatible.
$keystore = Join-Path (Split-Path $PSScriptRoot -Parent) 'keystore/debug.jks'
if (-not (Test-Path (Split-Path $keystore -Parent))) {
    New-Item -ItemType Directory -Force -Path (Split-Path $keystore -Parent) | Out-Null
}
if (-not (Test-Path $keystore)) {
    & keytool -genkeypair -keystore $keystore -storepass android -keypass android `
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 `
        -dname "CN=Android Debug,O=Android,C=US"
}
$apk = Join-Path $Out 'TimerRoot.apk'
& $apksigner sign --ks $keystore --ks-pass pass:android --key-pass pass:android --out $apk $aligned
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }
Write-Host "built $apk"
