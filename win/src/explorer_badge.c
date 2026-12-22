#include "explorer_badge.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>

static void build_ini_path(const char *folder_path, char *out, size_t cap) {
    size_t n = strlen(folder_path);
    if (n > 0 && (folder_path[n - 1] == '\\' || folder_path[n - 1] == '/')) {
        snprintf(out, cap, "%sdesktop.ini", folder_path);
    } else {
        snprintf(out, cap, "%s\\desktop.ini", folder_path);
    }
}

bool sbx_win_apply_folder_badge(const char *folder_path) {
    if (!folder_path || !folder_path[0]) return false;

    char exe_path[MAX_PATH] = {0};
    if (GetModuleFileNameA(NULL, exe_path, MAX_PATH) == 0) return false;

    char ini_path[MAX_PATH * 2];
    build_ini_path(folder_path, ini_path, sizeof(ini_path));

    /* Clear hidden/system/readonly attributes if desktop.ini already exists so fopen succeeds */
    SetFileAttributesA(ini_path, FILE_ATTRIBUTE_NORMAL);

    FILE *f = fopen(ini_path, "wb");
    if (!f) return false;
    /* Icon index 1 is IDI_FOLDER_BADGE embedded in syncbox-tray.exe */
    fprintf(f,
            "[.ShellClassInfo]\r\n"
            "IconResource=%s,1\r\n"
            "InfoTip=Synced by Syncbox (Zero-Knowledge P2P)\r\n"
            "[ViewState]\r\n"
            "Mode=\r\n"
            "Vid=\r\n"
            "FolderType=Generic\r\n",
            exe_path);
    fclose(f);

    /* Windows Explorer requires desktop.ini to be Hidden+System AND the folder to have Read-Only (or System) set */
    SetFileAttributesA(ini_path, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    DWORD attr = GetFileAttributesA(folder_path);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        SetFileAttributesA(folder_path, attr | FILE_ATTRIBUTE_READONLY);
    }

    SHChangeNotify(SHCNE_ATTRIBUTES | SHCNE_UPDATEDIR, SHCNF_PATHA | SHCNF_FLUSH, folder_path, NULL);
    return true;
}

bool sbx_win_remove_folder_badge(const char *folder_path) {
    if (!folder_path || !folder_path[0]) return false;

    char ini_path[MAX_PATH * 2];
    build_ini_path(folder_path, ini_path, sizeof(ini_path));

    SetFileAttributesA(ini_path, FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(ini_path);

    DWORD attr = GetFileAttributesA(folder_path);
    if (attr != INVALID_FILE_ATTRIBUTES) {
        SetFileAttributesA(folder_path, attr & ~(DWORD)FILE_ATTRIBUTE_READONLY);
    }

    SHChangeNotify(SHCNE_ATTRIBUTES | SHCNE_UPDATEDIR, SHCNF_PATHA | SHCNF_FLUSH, folder_path, NULL);
    return true;
}

bool sbx_win_has_folder_badge(const char *folder_path) {
    if (!folder_path || !folder_path[0]) return false;
    char ini_path[MAX_PATH * 2];
    build_ini_path(folder_path, ini_path, sizeof(ini_path));
    FILE *f = fopen(ini_path, "rb");
    if (!f) return false;
    char buf[512] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, "Syncbox") != NULL;
}

static const char *RUN_SUBKEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const char *RUN_VALUE  = "Syncbox";

bool sbx_win_is_autostart_enabled(void) {
    HKEY hKey = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, RUN_SUBKEY, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, sz = 0;
    LONG rc = RegQueryValueExA(hKey, RUN_VALUE, NULL, &type, NULL, &sz);
    RegCloseKey(hKey);
    return (rc == ERROR_SUCCESS && sz > 0);
}

bool sbx_win_set_autostart(bool enable) {
    HKEY hKey = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, RUN_SUBKEY, 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc;
    if (enable) {
        char exe_path[MAX_PATH] = {0};
        if (GetModuleFileNameA(NULL, exe_path, MAX_PATH) == 0) {
            RegCloseKey(hKey);
            return false;
        }
        char cmd[MAX_PATH + 32];
        snprintf(cmd, sizeof(cmd), "\"%s\" --minimized", exe_path);
        rc = RegSetValueExA(hKey, RUN_VALUE, 0, REG_SZ, (const BYTE *)cmd, (DWORD)(strlen(cmd) + 1));
    } else {
        rc = RegDeleteValueA(hKey, RUN_VALUE);
        if (rc == ERROR_FILE_NOT_FOUND) rc = ERROR_SUCCESS;
    }
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}
