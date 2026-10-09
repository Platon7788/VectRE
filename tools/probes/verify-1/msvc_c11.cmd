@echo off
rem VERIFY-1: MSVC C11 syntax check of emitted C (no object, no link, nothing run).
rem   msvc_c11.cmd <x86|x64> <file.c> [more .c ...]
rem VCVARS overrides the vcvarsall.bat location; TMP/TEMP must already point at D:.
setlocal
if "%VCVARS%"=="" set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvarsall.bat"
call "%VCVARS%" %1 >nul || exit /b 2
shift
:next
if "%~1"=="" exit /b 0
echo === %~1
cl /nologo /std:c11 /Zs /W4 "%~1"
echo exit %ERRORLEVEL%
shift
goto next
