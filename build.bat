@echo off
echo Compiling PS1 Extractor...
gcc main.c chd_src\src\*.c chd_src\deps\lzma-25.01\src\LzmaDec.c chd_src\deps\miniz-3.1.1\miniz.c chd_src\deps\zstd-1.5.7\zstddeclib.c -o PS1_Extractor_File_Binary.exe -s -O3 -mwindows -lcomctl32 -I"chd_src\include" -I"chd_src" -I"chd_src\deps\lzma-25.01\include" -I"chd_src\deps\miniz-3.1.1" -I"chd_src\deps\zstd-1.5.7" -DWANT_RAW_DATA_SECTOR=1 -DWANT_SUBCODE=1 -DVERIFY_BLOCK_CRC=1 -ladvapi32 -lcomdlg32 -lole32 -luuid
if %errorlevel% neq 0 (
    echo Compilation failed!
    pause
    exit /b %errorlevel%
)
echo Compilation successful! PS1 Extractor File Binary.exe created.
pause
