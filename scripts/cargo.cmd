@echo off
rem Runs cargo inside an initialized MSVC x64 environment.
rem Usage: scripts\cargo.cmd test --manifest-path src-tauri\Cargo.toml
set "PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;%PATH%"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
cargo %*
