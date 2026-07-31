#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wincrypt.h>
#include <process.h>
#include <windowsx.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>

#include "libchdr/chd.h"

#define ID_BTN_OPEN 101
#define ID_BTN_EXTRACT 102
#define ID_TREEVIEW 103
#define ID_TAB 104
#define ID_LBL_ABOUT 105
#define ID_LBL_MD5 106
#define ID_LBL_SHA1 107
#define ID_MENU_EXTRACT 201

HWND hTreeView;
HWND hBtnOpen;
HWND hBtnExtract;
HWND hStatus;
HWND hLblAbout;
HWND hLblMD5;
HWND hLblSHA1;

char g_current_file[260] = {0};

// Background thread para hashes
unsigned __stdcall HashThreadProc(void* arg) {
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHashMD5 = 0;
    HCRYPTHASH hHashSHA1 = 0;
    
    SetWindowTextW(hLblMD5, L"MD5: Calculating...");
    SetWindowTextW(hLblSHA1, L"SHA-1: Calculating...");
    
    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return 0;
    CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHashMD5);
    CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHashSHA1);
    
    FILE* f = fopen(g_current_file, "rb");
    if (f) {
        uint8_t buffer[1024 * 128];
        size_t bytesRead;
        while ((bytesRead = fread(buffer, 1, sizeof(buffer), f)) > 0) {
            CryptHashData(hHashMD5, buffer, bytesRead, 0);
            CryptHashData(hHashSHA1, buffer, bytesRead, 0);
        }
        fclose(f);
        
        uint8_t md5_hash[16]; DWORD md5_len = 16;
        uint8_t sha1_hash[20]; DWORD sha1_len = 20;
        CryptGetHashParam(hHashMD5, HP_HASHVAL, md5_hash, &md5_len, 0);
        CryptGetHashParam(hHashSHA1, HP_HASHVAL, sha1_hash, &sha1_len, 0);
        
        char md5_str[64] = "MD5: ";
        char sha1_str[64] = "SHA-1: ";
        for (int i = 0; i < 16; i++) sprintf(&md5_str[5 + i*2], "%02x", md5_hash[i]);
        for (int i = 0; i < 20; i++) sprintf(&sha1_str[7 + i*2], "%02x", sha1_hash[i]);
        
        SetWindowTextA(hLblMD5, md5_str);
        SetWindowTextA(hLblSHA1, sha1_str);
    }
    
    if (hHashMD5) CryptDestroyHash(hHashMD5);
    if (hHashSHA1) CryptDestroyHash(hHashSHA1);
    if (hProv) CryptReleaseContext(hProv, 0);
    return 0;
}

#pragma pack(push, 1)
typedef struct {
    uint8_t length;
    uint8_t ext_attr_length;
    uint32_t extent_lba_le;
    uint32_t extent_lba_be;
    uint32_t data_length_le;
    uint32_t data_length_be;
    uint8_t date[7];
    uint8_t flags;
    uint8_t file_unit_size;
    uint8_t interleave_gap;
    uint16_t vol_seq_num_le;
    uint16_t vol_seq_num_be;
    uint8_t name_len;
    char name[1];
} DirectoryRecord;
#pragma pack(pop)

typedef enum { TYPE_BIN, TYPE_CHD } FileType;
FileType g_type;
FILE* g_fBin = NULL;
chd_file* g_chd = NULL;
uint32_t g_hunk_bytes = 0;
uint32_t g_sectors_per_hunk = 0;
uint32_t g_unit_bytes = 2352;

void AddTreeItem(HWND hwndTV, const char* text, HTREEITEM hParent) {
    TVINSERTSTRUCT tvins;
    tvins.hParent = hParent;
    tvins.hInsertAfter = TVI_LAST;
    tvins.item.mask = TVIF_TEXT;
    tvins.item.pszText = (char*)text;
    SendMessage(hwndTV, TVM_INSERTITEM, 0, (LPARAM)&tvins);
}

int LerSetorLogico(uint32_t lba, uint8_t* out_2048) {
    if (g_type == TYPE_BIN && g_fBin) {
        uint32_t header_offset = (g_unit_bytes == 2048) ? 0 : 24;
        fseek(g_fBin, lba * g_unit_bytes + header_offset, SEEK_SET);
        if (fread(out_2048, 1, 2048, g_fBin) == 2048) return 1;
    } else if (g_type == TYPE_CHD && g_chd) {
        uint32_t hunk = lba / g_sectors_per_hunk;
        uint32_t offset = lba % g_sectors_per_hunk;
        uint8_t* hunk_buf = (uint8_t*)malloc(g_hunk_bytes);
        if (chd_read(g_chd, hunk, hunk_buf) == CHDERR_NONE) {
            memcpy(out_2048, hunk_buf + (offset * g_unit_bytes) + 24, 2048);
            free(hunk_buf);
            return 1;
        }
        free(hunk_buf);
    }
    return 0;
}

void ParseDiretorioISO9660(uint32_t lba, uint32_t length, HTREEITEM hParent) {
    uint32_t lba_count = (length + 2047) / 2048;
    for (uint32_t i = 0; i < lba_count; i++) {
        uint8_t sector[2048];
        if (!LerSetorLogico(lba + i, sector)) break;
        
        uint32_t offset = 0;
        while (offset < 2048) {
            DirectoryRecord* dr = (DirectoryRecord*)&sector[offset];
            if (dr->length == 0) break;
            
            if (dr->name_len > 0 && dr->name[0] != 0x00 && dr->name[0] != 0x01) {
                char nome[256] = {0};
                memcpy(nome, dr->name, dr->name_len);
                char* sep = strchr(nome, ';');
                if (sep) *sep = '\0';
                
                DirectoryRecord* heap_dr = (DirectoryRecord*)malloc(dr->length);
                memcpy(heap_dr, dr, dr->length);
                
                HTREEITEM hItem = (HTREEITEM)SendMessage(hTreeView, TVM_INSERTITEM, 0, (LPARAM)&(TVINSERTSTRUCT){hParent, TVI_LAST, {TVIF_TEXT|TVIF_PARAM, 0, 0, 0, nome, 0, 0, 0, 0, (LPARAM)heap_dr}});
                if (dr->flags & 0x02) { // É diretório
                    ParseDiretorioISO9660(dr->extent_lba_le, dr->data_length_le, hItem);
                }
            }
            offset += dr->length;
        }
    }
}

void ExtractAllTreeItems(HWND hwnd, HWND hwndTV, HTREEITEM hItem, const char* currentPath) {
    while (hItem) {
        TVITEM tvi;
        tvi.mask = TVIF_PARAM | TVIF_TEXT;
        tvi.hItem = hItem;
        char itemName[260] = {0};
        tvi.pszText = itemName;
        tvi.cchTextMax = 260;
        TreeView_GetItem(hwndTV, &tvi);
        
        if (tvi.lParam) {
            DirectoryRecord* dr = (DirectoryRecord*)tvi.lParam;
            char cleanName[260];
            strcpy(cleanName, itemName);
            char* version = strrchr(cleanName, ';');
            if (version) *version = '\0';
            
            char fullPath[512];
            sprintf(fullPath, "%s\\%s", currentPath, cleanName);
            
            if (dr->flags & 0x02) { // Directory
                CreateDirectoryA(fullPath, NULL);
                HTREEITEM hChild = TreeView_GetChild(hwndTV, hItem);
                if (hChild) {
                    ExtractAllTreeItems(hwnd, hwndTV, hChild, fullPath);
                }
            } else { // File
                FILE* out = fopen(fullPath, "wb");
                if (out) {
                    uint32_t lba = dr->extent_lba_le;
                    uint32_t size = dr->data_length_le;
                    uint8_t buffer[2048];
                    uint32_t remaining = size;
                    while (remaining > 0) {
                        if (LerSetorLogico(lba, buffer)) {
                            uint32_t to_write = (remaining > 2048) ? 2048 : remaining;
                            fwrite(buffer, 1, to_write, out);
                            remaining -= to_write;
                            lba++;
                        } else {
                            break;
                        }
                    }
                    fclose(out);
                }
            }
        }
        
        hItem = TreeView_GetNextSibling(hwndTV, hItem);
    }
}

void ExtractISO(const char* filepath, HWND hwnd) {
    char ext[10] = {0};
    const char* dot = strrchr(filepath, '.');
    if (dot) strcpy(ext, dot);
    _strlwr(ext);
    
    strcpy(g_current_file, filepath);

    char bin_path[260] = {0};
    strcpy(bin_path, filepath);

    if (strcmp(ext, ".cue") == 0) {
        FILE* f = fopen(filepath, "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                if (strstr(line, "FILE") && strstr(line, "BINARY")) {
                    char* firstQuote = strchr(line, '\"');
                    if (firstQuote) {
                        char* secondQuote = strchr(firstQuote + 1, '\"');
                        if (secondQuote) {
                            int len = secondQuote - firstQuote - 1;
                            strncpy(bin_path, firstQuote + 1, len);
                            bin_path[len] = '\0';
                            char dir[260];
                            strcpy(dir, filepath);
                            char* last_slash = strrchr(dir, '\\');
                            if (!last_slash) last_slash = strrchr(dir, '/');
                            if (last_slash) {
                                *(last_slash + 1) = '\0';
                                strcat(dir, bin_path);
                                strcpy(bin_path, dir);
                            }
                            break;
                        }
                    }
                }
            }
            fclose(f);
        }
        dot = strrchr(bin_path, '.');
        if (dot) strcpy(ext, dot);
        _strlwr(ext);
    }

    if (g_chd) { chd_close(g_chd); g_chd = NULL; }
    if (g_fBin) { fclose(g_fBin); g_fBin = NULL; }

    if (strcmp(ext, ".chd") == 0) {
        if (chd_open(bin_path, CHD_OPEN_READ, NULL, &g_chd) == CHDERR_NONE) {
            g_type = TYPE_CHD;
            const chd_header* header = chd_get_header(g_chd);
            g_hunk_bytes = header->hunkbytes;
            g_unit_bytes = header->unitbytes > 0 ? header->unitbytes : 2352;
            g_sectors_per_hunk = g_hunk_bytes / g_unit_bytes;
        } else return;
    } else if (strcmp(ext, ".bin") == 0) {
        g_fBin = fopen(bin_path, "rb");
        if (g_fBin) {
            g_type = TYPE_BIN;
            fseek(g_fBin, 0, SEEK_END);
            long fsize = ftell(g_fBin);
            fseek(g_fBin, 0, SEEK_SET);
            if (fsize % 2352 == 0) g_unit_bytes = 2352;
            else if (fsize % 2048 == 0) g_unit_bytes = 2048;
            else g_unit_bytes = 2352;
        } else return;
    }

    uint8_t pvd[2048];
    if (LerSetorLogico(16, pvd)) {
        if (memcmp(&pvd[1], "CD001", 5) == 0) {
            char vol_id[33] = {0};
            memcpy(vol_id, &pvd[40], 32);
            for (int i = 31; i >= 0; i--) {
                if (vol_id[i] == ' ') vol_id[i] = '\0';
                else if (vol_id[i] != '\0') break;
            }
            if (vol_id[0] == '\0') {
                const char* slash = strrchr(filepath, '\\');
                if (!slash) slash = strrchr(filepath, '/');
                const char* filename = slash ? slash + 1 : filepath;
                strcpy(vol_id, filename);
                char* ext = strrchr(vol_id, '.');
                if (ext) *ext = '\0';
            }
            if (vol_id[0] == '\0') strcpy(vol_id, "PS1 DISC");
            
            DirectoryRecord* root_dr = (DirectoryRecord*)&pvd[156];
            HTREEITEM hRoot = (HTREEITEM)SendMessage(hTreeView, TVM_INSERTITEM, 0, (LPARAM)&(TVINSERTSTRUCT){TVI_ROOT, TVI_LAST, {TVIF_TEXT, 0, 0, 0, vol_id}});
            ParseDiretorioISO9660(root_dr->extent_lba_le, root_dr->data_length_le, hRoot);
            SetWindowTextW(hStatus, L"ISO9660 Read Successful!");
            EnableWindow(hBtnExtract, TRUE);
        } else {
            MessageBoxW(hwnd, L"No ISO9660 file system found! If this is an audio track (e.g. Track 2, 11), it contains no files.", L"Error", MB_ICONERROR);
            SetWindowTextW(hStatus, L"Error: Not a data track.");
        }
        
        // Inicia a hash automaticamente em background
        _beginthreadex(NULL, 0, HashThreadProc, NULL, 0, NULL);
    } else {
        SetWindowTextW(hStatus, L"Error reading sectors.");
    }
}

#define ID_RADIO_PT 201
#define ID_RADIO_EN 202

LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
        case WM_CREATE: {
            hBtnOpen = CreateWindowW(L"BUTTON", L"Open File .CUE / .BIN / .CHD", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 10, 10, 250, 30, hwnd, (HMENU)ID_BTN_OPEN, NULL, NULL);
            hBtnExtract = CreateWindowW(L"BUTTON", L"Extract All", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON | WS_DISABLED, 270, 10, 180, 30, hwnd, (HMENU)ID_BTN_EXTRACT, NULL, NULL);
            
            hTreeView = CreateWindowEx(0, WC_TREEVIEW, "Tree View", 
                WS_VISIBLE | WS_CHILD | WS_BORDER | TVS_HASLINES | TVS_HASBUTTONS | TVS_LINESATROOT,
                10, 50, 760, 440, hwnd, (HMENU)ID_TREEVIEW, NULL, NULL);
                
            hLblMD5 = CreateWindowW(L"STATIC", L"MD5: ", WS_VISIBLE | WS_CHILD, 10, 500, 760, 20, hwnd, NULL, NULL, NULL);
            hLblSHA1 = CreateWindowW(L"STATIC", L"SHA-1: ", WS_VISIBLE | WS_CHILD, 10, 525, 760, 20, hwnd, NULL, NULL, NULL);
            hStatus = CreateWindowW(L"STATIC", L"Ready", WS_VISIBLE | WS_CHILD, 10, 555, 500, 20, hwnd, NULL, NULL, NULL);
            
            hLblAbout = CreateWindowW(L"STATIC", L"Developed by Fábio AP (fabioap_cpu)", WS_VISIBLE | WS_CHILD | SS_RIGHT, 510, 555, 260, 20, hwnd, (HMENU)ID_LBL_ABOUT, NULL, NULL);
            
            break;
        }
        case WM_NOTIFY: {
            if (((LPNMHDR)lParam)->code == NM_RCLICK && ((LPNMHDR)lParam)->idFrom == ID_TREEVIEW) {
                DWORD dwPos = GetMessagePos();
                POINT pt;
                pt.x = GET_X_LPARAM(dwPos);
                pt.y = GET_Y_LPARAM(dwPos);
                
                POINT ptClient = pt;
                ScreenToClient(hTreeView, &ptClient);
                
                TVHITTESTINFO ht = {0};
                ht.pt = ptClient;
                TreeView_HitTest(hTreeView, &ht);
                
                if (ht.flags & (TVHT_ONITEM | TVHT_ONITEMINDENT | TVHT_ONITEMBUTTON | TVHT_ONITEMRIGHT)) {
                    TreeView_SelectItem(hTreeView, ht.hItem);
                    
                    HMENU hMenu = CreatePopupMenu();
                    InsertMenuW(hMenu, 0, MF_BYPOSITION | MF_STRING, ID_MENU_EXTRACT, L"Extract File");
                    TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);
                    DestroyMenu(hMenu);
                }
            }
            break;
        }
        case WM_COMMAND: {
            if (LOWORD(wParam) == ID_MENU_EXTRACT) {
                HTREEITEM hItem = TreeView_GetSelection(hTreeView);
                if (hItem) {
                    TVITEM tvi;
                    tvi.mask = TVIF_PARAM;
                    tvi.hItem = hItem;
                    TreeView_GetItem(hTreeView, &tvi);
                    if (tvi.lParam) {
                        DirectoryRecord* dr = (DirectoryRecord*)tvi.lParam;
                        if (dr) {
                            if (dr->flags & 0x02) {
                                MessageBoxW(hwnd, L"Please select a file to extract, not a folder.", L"Info", MB_ICONINFORMATION);
                            } else {
                                char original_name[256] = {0};
                                int name_len = dr->name_len;
                                memcpy(original_name, dr->name, name_len);
                                // Remove ;1 versioning if present
                                char* version = strrchr(original_name, ';');
                                if (version) *version = '\0';
                                
                                OPENFILENAMEA ofn;
                                char szFile[260];
                                strcpy(szFile, original_name);
                            ZeroMemory(&ofn, sizeof(ofn));
                            ofn.lStructSize = sizeof(ofn);
                            ofn.hwndOwner = hwnd;
                            ofn.lpstrFile = szFile;
                            ofn.nMaxFile = sizeof(szFile);
                            ofn.lpstrFilter = "All Files\0*.*\0";
                            ofn.nFilterIndex = 1;
                            ofn.Flags = OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT;
                            
                            if (GetSaveFileNameA(&ofn) == TRUE) {
                                FILE* out = fopen(szFile, "wb");
                                if (out) {
                                    uint32_t lba = dr->extent_lba_le;
                                    uint32_t size = dr->data_length_le;
                                    uint8_t buffer[2048];
                                    
                                    uint32_t remaining = size;
                                    while (remaining > 0) {
                                        if (LerSetorLogico(lba, buffer)) {
                                            uint32_t to_write = (remaining > 2048) ? 2048 : remaining;
                                            fwrite(buffer, 1, to_write, out);
                                            remaining -= to_write;
                                            lba++;
                                        } else {
                                            MessageBoxW(hwnd, L"Error reading sector during extraction.", L"Error", MB_ICONERROR);
                                            break;
                                        }
                                    }
                                    fclose(out);
                                    if (remaining == 0) {
                                        MessageBoxW(hwnd, L"File extracted successfully!", L"Success", MB_OK | MB_ICONINFORMATION);
                                        char dir_path[260];
                                        strcpy(dir_path, szFile);
                                        char* last_slash = strrchr(dir_path, '\\');
                                        if (last_slash) {
                                            *last_slash = '\0';
                                            ShellExecuteA(NULL, "open", dir_path, NULL, NULL, SW_SHOWDEFAULT);
                                        }
                                    }
                                } else {
                                    MessageBoxW(hwnd, L"Could not create destination file.", L"Error", MB_ICONERROR);
                                }
                                }
                            }
                        }
                    }
                }
            } else if (LOWORD(wParam) == ID_BTN_OPEN) {
                OPENFILENAME ofn;
                char szFile[260] = {0};
                ZeroMemory(&ofn, sizeof(ofn));
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hwnd;
                ofn.lpstrFile = szFile;
                ofn.nMaxFile = sizeof(szFile);
                ofn.lpstrFilter = "PS1 Files\0*.cue;*.bin;*.chd\0All\0*.*\0";
                ofn.nFilterIndex = 1;
                ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;
                if (GetOpenFileName(&ofn) == TRUE) {
                    TreeView_DeleteAllItems(hTreeView);
                    SetWindowTextA(hLblMD5, "MD5: ");
                    SetWindowTextA(hLblSHA1, "SHA-1: ");
                    ExtractISO(szFile, hwnd);
                }
            } else if (LOWORD(wParam) == ID_BTN_EXTRACT) {
                IFileOpenDialog *pFileOpen;
                HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_ALL, &IID_IFileOpenDialog, (void**)&pFileOpen);
                if (SUCCEEDED(hr)) {
                    DWORD dwOptions;
                    pFileOpen->lpVtbl->GetOptions(pFileOpen, &dwOptions);
                    pFileOpen->lpVtbl->SetOptions(pFileOpen, dwOptions | FOS_PICKFOLDERS);
                    
                    hr = pFileOpen->lpVtbl->Show(pFileOpen, hwnd);
                    if (SUCCEEDED(hr)) {
                        IShellItem *pItem;
                        hr = pFileOpen->lpVtbl->GetResult(pFileOpen, &pItem);
                        if (SUCCEEDED(hr)) {
                            PWSTR pszFilePath;
                            hr = pItem->lpVtbl->GetDisplayName(pItem, SIGDN_FILESYSPATH, &pszFilePath);
                            if (SUCCEEDED(hr)) {
                                char path[MAX_PATH];
                                WideCharToMultiByte(CP_UTF8, 0, pszFilePath, -1, path, MAX_PATH, NULL, NULL);
                                
                                SetWindowTextW(hStatus, L"Extracting files...");
                                HTREEITEM hRoot = TreeView_GetRoot(hTreeView);
                                if (hRoot) {
                                    HTREEITEM hChild = TreeView_GetChild(hTreeView, hRoot);
                                    ExtractAllTreeItems(hwnd, hTreeView, hChild, path);
                                }
                                SetWindowTextW(hStatus, L"Extraction Complete!");
                                MessageBoxW(hwnd, L"All files extracted successfully!", L"Success", MB_OK | MB_ICONINFORMATION);
                                ShellExecuteA(NULL, "open", path, NULL, NULL, SW_SHOWDEFAULT);
                                
                                CoTaskMemFree(pszFilePath);
                            }
                            pItem->lpVtbl->Release(pItem);
                        }
                    }
                    pFileOpen->lpVtbl->Release(pFileOpen);
                }
            }
            break;
        }
        case WM_DESTROY:
            if (g_chd) chd_close(g_chd);
            if (g_fBin) fclose(g_fBin);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, uMsg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icex;
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES;
    InitCommonControlsEx(&icex);
    
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"PS1_Class";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW);
    RegisterClassW(&wc);
    
    int screenW = GetSystemMetrics(SM_CXSCREEN);
    int screenH = GetSystemMetrics(SM_CYSCREEN);
    int windowW = 800;
    int windowH = 630;
    int xPos = (screenW - windowW) / 2;
    int yPos = (screenH - windowH) / 2;
    
    HWND hwnd = CreateWindowExW(0, L"PS1_Class", L"PS1 Extractor File Binary", WS_OVERLAPPEDWINDOW, xPos, yPos, windowW, windowH, NULL, NULL, hInstance, NULL);
    if (!hwnd) return 0;
    
    ShowWindow(hwnd, nCmdShow);
    MSG msg = {0};
    while (GetMessage(&msg, NULL, 0, 0)) { TranslateMessage(&msg); DispatchMessage(&msg); }
    return 0;
}
