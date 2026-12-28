@echo off
rem ============================================================
rem  pngzlib.bat -- launcher for pngzlib.py
rem  Drag a PNG onto this file to inspect hidden zlib streams.
rem  NOTE: keep this file pure ASCII -- cmd.exe parses .bat
rem        using the OEM codepage, so Chinese text here would
rem        be mangled. All Chinese output comes from Python.
rem ============================================================
setlocal
set "PYTHONIOENCODING=utf-8"
set "PYTHONUTF8=1"

rem ---- locate Python ----
set "PY="
if exist "%~dp0..\..\_box\venv\Scripts\python.exe" set "PY=%~dp0..\..\_box\venv\Scripts\python.exe"
if not defined PY if exist "%~dp0python.exe" set "PY=%~dp0python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python310\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe" set "PY=%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe"
if not defined PY if exist "C:\Python313\python.exe" set "PY=C:\Python313\python.exe"
if not defined PY if exist "C:\Python312\python.exe" set "PY=C:\Python312\python.exe"
if not defined PY if exist "C:\Python311\python.exe" set "PY=C:\Python311\python.exe"
if not defined PY if exist "C:\Python310\python.exe" set "PY=C:\Python310\python.exe"
if not defined PY for %%i in (python.exe) do if exist "%%~$PATH:i" set "PY=%%~$PATH:i"
if not defined PY for %%i in (python3.exe) do if exist "%%~$PATH:i" set "PY=%%~$PATH:i"
if not defined PY (
    echo [ERROR] Python not found.
    echo.
    echo   Install Python 3.9+ and make sure it is on PATH,
    echo   or run _box\setup.ps1 once to let the toolbox find it.
    echo.
    echo   You can also edit this .bat and set PY manually.
    if not defined PNGZLIB_NO_PAUSE pause
    exit /b 1
)

rem ---- no argument: show usage ----
if "%~1"=="" goto USAGE

rem ---- arguments given: forward them all ----
"%PY%" -X utf8 "%~dp0pngzlib.py" %*
set "RC=%ERRORLEVEL%"
if defined PNGZLIB_NO_PAUSE exit /b %RC%
echo.
echo Press any key to close...
pause >nul
exit /b %RC%

:USAGE
echo.
echo    PNG hidden zlib stream extractor
echo    ================================
echo.
echo    Extract concatenated zlib streams hidden inside PNG IDAT data.
echo    The first stream is the visible image; a second stream is hidden.
echo    By default it only analyzes; pass -o DIR to write extracted files.
echo.
echo    How to use:
echo      1^) Drag a PNG onto this .bat
echo      2^) Or run from a command line:
echo           pngzlib.bat "D:\path\to\target.png" -o "outdir"
echo.
echo    For full options:  pngzlib.bat --help
echo.
set "TARGET="
set /p "TARGET=   Paste a PNG path here (or press Enter to quit): "
if not defined TARGET exit /b 0
"%PY%" -X utf8 "%~dp0pngzlib.py" "%TARGET%"
echo.
if not defined PNGZLIB_NO_PAUSE pause
exit /b 0
