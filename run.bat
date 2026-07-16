@echo off
chcp 65001 >nul 2>&1
cd /d "%~dp0"

:: 检查 Python
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 未找到 Python，请先安装 Python 3.9+
    pause
    exit /b 1
)

:: 安装依赖
echo [*] 检查/安装依赖...
python -m pip install -r requirements.txt -q

:: 运行扫描
if "%1"=="" (
    echo.
    echo ========================================
    echo   ScanGlobal - CDN绕过 & 真实IP探测
    echo ========================================
    echo.
    echo   用法: run.bat ^<网址或域名^>
    echo   示例: run.bat https://example.com/path
    echo   示例: run.bat example.com
    echo.
    pause
    exit /b 0
)

echo [*] 开始扫描目标: %1
echo.

python -m scan_global.cli %*

pause
