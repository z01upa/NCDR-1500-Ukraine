@echo off
rem For a LEGITIMATE matching exported SH4 Windows CE SDK prompt only.
rem Arguments: a brand-new private output folder and the frozen 018 provider folder.
rem Do not install, modify a disc or ROM, or bypass the ordinary startup path.
if "%~1"=="" exit /b 2
if "%~2"=="" exit /b 2
if not exist "%~f2\provider_stream_018.c" exit /b 2
if not exist "%~f2\provider_db_018.h" exit /b 2
if exist "%~f1" exit /b 2
set "OMEGA_018_PROVIDER=%~f2"
mkdir "%~f1" || exit /b 2
pushd "%~f1" || exit /b 2
clsh.exe /nologo /W4 /Od /Zi /I"%OMEGA_018_PROVIDER%" /c ^
 "%~dp0provider_probe_wince_019.c" "%~dp0provider_capture_019.c" ^
 "%OMEGA_018_PROVIDER%\provider_stream_018.c"
if errorlevel 1 goto fail
rem Keep the matched SDK's ordinary CRT. This does not qualify other CRTs/SDKs.
link.exe /nologo /debug /map /machine:SH4 /subsystem:WINDOWSCE,2.12 ^
 /out:provider_probe_019.exe provider_probe_wince_019.obj provider_capture_019.obj provider_stream_018.obj coredll.lib
if errorlevel 1 goto fail
dumpbin.exe /headers /imports provider_probe_019.exe >sdk-pe-audit.txt
if errorlevel 1 goto fail
popd
exit /b 0
:fail
popd
exit /b 2
