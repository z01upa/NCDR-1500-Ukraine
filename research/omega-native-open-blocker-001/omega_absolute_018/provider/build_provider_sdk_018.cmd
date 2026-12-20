@echo off
rem Run from the legitimate matching exported SH4 Windows CE SDK prompt only.
rem The caller selects an entirely new PRIVATE directory for outputs.
rem Do not put the result on a device or into a ROM/CD image.
if "%~1"=="" exit /b 2
if exist "%~1" exit /b 2
mkdir "%~1" || exit /b 2
pushd "%~1" || exit /b 2
clsh.exe /nologo /W4 /Od /Zi /c "%~dp0provider_probe_wince_018.c" "%~dp0provider_stream_018.c"
if errorlevel 1 goto fail
rem Honor SDK startup; no /ENTRY override and no non-SDK CRT substitutions.
link.exe /nologo /debug /map /machine:SH4 /subsystem:WINDOWSCE,2.12 ^
 /out:provider_probe_018.exe provider_probe_wince_018.obj provider_stream_018.obj coredll.lib
if errorlevel 1 goto fail
dumpbin.exe /headers /imports provider_probe_018.exe > sdk-pe-audit.txt
if errorlevel 1 goto fail
popd
exit /b 0
:fail
popd
exit /b 2
