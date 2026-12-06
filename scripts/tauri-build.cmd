@echo off
rem Builds the production app and Windows installers (NSIS + MSI) inside an MSVC x64 environment.
rem Branding and version metadata are applied and validated first; the build aborts if they are inconsistent.
set "PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;%PATH%"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
set CARGO_BUILD_JOBS=4
call node scripts\brand.mjs || exit /b 1
call node scripts\validate-release.mjs || exit /b 1
call npx tauri build %*
