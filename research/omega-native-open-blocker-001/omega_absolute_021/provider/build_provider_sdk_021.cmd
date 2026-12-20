@echo off
setlocal
rem This is a recipe, not a validated SDK or a deployment mechanism.
rem Run ONLY in a licensed, matching CE 2.12 SuperH target build prompt.
rem First parameter: new private output directory. Second: exact O20 checkout.
if "%~1"=="" exit /b 2
if "%~2"=="" exit /b 2
set "P18=%~f2\research\omega-native-open-blocker-001\omega_absolute_018\provider"
set "P19=%~f2\research\omega-native-open-blocker-001\omega_absolute_019\provider"
if not exist "%P18%\provider_stream_018.c" exit /b 2
if not exist "%P19%\provider_capture_019.c" exit /b 2
if exist "%~f1" exit /b 2
mkdir "%~f1" || exit /b 2
pushd "%~f1" || exit /b 2
clsh.exe /nologo /W4 /Od /Zi /I"%P18%" /I"%P19%" /c ^
  "%~dp0provider_probe_wince_021.c" "%~dp0provider_rom_capture_021.c" ^
  "%P19%\provider_capture_019.c" "%P18%\provider_stream_018.c"
if errorlevel 1 goto fail
link.exe /nologo /debug /map /machine:SH4 /subsystem:WINDOWSCE,2.12 ^
  /out:provider_probe_021.exe provider_probe_wince_021.obj provider_rom_capture_021.obj ^
  provider_capture_019.obj provider_stream_018.obj coredll.lib
if errorlevel 1 goto fail
dumpbin.exe /headers /imports provider_probe_021.exe >sdk-pe-audit.txt
if errorlevel 1 goto fail
popd
exit /b 0
:fail
popd
exit /b 2
