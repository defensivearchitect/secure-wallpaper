@echo off
chcp 65001 >nul
rem  Bir videoyu temizler (video-only remux) - tamamen native, Python gerekmez.
rem  Kullanim: bu dosyanin uzerine bir video SURUKLE-BIRAK, ya da:
rem           TEMIZLE.bat "C:\yol\video.mov"
setlocal
if "%~1"=="" (
  echo.
  set /p VID="  Temizlenecek video yolunu yaz: "
) else (
  set "VID=%~1"
)
if "%VID%"=="" ( echo video verilmedi. & pause & exit /b 1 )
if not exist "%~dp1clean" mkdir "%~dp1clean"
set "OUT=%~dp1clean\%~n1_clean.mp4"
echo.
echo   Temizleniyor (AppContainer sandbox icinde): %~nx1
"%~dp0media-guard.exe" --clean "%VID%" "%OUT%"
if errorlevel 1 ( echo   HATA: temizlenemedi. & pause & exit /b 1 )
echo   Bitti -^> %OUT%
echo.
pause
