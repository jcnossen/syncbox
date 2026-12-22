#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "syncbox/crypto.h"
#include "syncbox/net.h"
#include "syncbox/node.h"
#include "syncbox/store.h"
#include "syncbox/types.h"

#include "../res/resource.h"
#include "explorer_badge.h"

#define WM_SBX_TRAY     (WM_APP + 1)
#define WM_SBX_REFRESH  (WM_APP + 2)
#define WM_SBX_LOG      (WM_APP + 3)

#define SBX_DEFAULT_COORDINATOR "https://syncbox.jcnossen.nl"
#define MAIN_WND_CLASS          "SyncboxDesktopMainWnd"
#define SETTINGS_WND_CLASS      "SyncboxSettingsWnd"

typedef struct {
    HINSTANCE      hInst;
    HWND           hMain;
    HWND           hStatus;
    HWND           hListFolders;
    HWND           hListPeers;
    HWND           hLog;
    HWND           hBtnPause;
    HFONT          hFont;
    HFONT          hFontBold;
    NOTIFYICONDATAA nid;

    char           data_dir[SBX_MAX_PATH];
    char           manual_peer[128];

    CRITICAL_SECTION lock;
    sbx_node_t    *node;
    HANDLE         sync_thread;
    HANDLE         sync_wake_ev;
    volatile LONG  running;
    volatile LONG  paused;
    volatile LONG  syncing;
    uint64_t       last_sync_ms;
} app_state_t;

static app_state_t g_app;

/* ---------------- Helper utilities ---------------- */

static void fmt_bytes(uint64_t bytes, char *out, size_t cap) {
    const char *units[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    double v = (double)bytes;
    int u = 0;
    while (v >= 1024.0 && u < 4) { v /= 1024.0; u++; }
    if (u == 0) snprintf(out, cap, "%llu B", (unsigned long long)bytes);
    else snprintf(out, cap, "%.1f %s", v, units[u]);
}

static void post_log(const char *msg) {
    if (!g_app.hMain || !msg) return;
    char *copy = _strdup(msg);
    if (copy) PostMessageA(g_app.hMain, WM_SBX_LOG, 0, (LPARAM)copy);
}

static void append_log_ui(const char *msg) {
    if (!g_app.hLog) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[1024];
    snprintf(line, sizeof(line), "[%02u:%02u:%02u] %s\r\n",
             (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond, msg);

    int len = GetWindowTextLengthA(g_app.hLog);
    if (len > 24000) {
        SendMessageA(g_app.hLog, EM_SETSEL, 0, 8000);
        SendMessageA(g_app.hLog, EM_REPLACESEL, FALSE, (LPARAM)"");
        len = GetWindowTextLengthA(g_app.hLog);
    }
    SendMessageA(g_app.hLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageA(g_app.hLog, EM_REPLACESEL, FALSE, (LPARAM)line);
}

static void copy_text_to_clipboard(HWND owner, const char *text) {
    if (!text) return;
    size_t len = strlen(text) + 1;
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hMem) return;
    void *ptr = GlobalLock(hMem);
    if (ptr) {
        memcpy(ptr, text, len);
        GlobalUnlock(hMem);
    }
    if (OpenClipboard(owner)) {
        EmptyClipboard();
        SetClipboardData(CF_TEXT, hMem);
        CloseClipboard();
    } else {
        GlobalFree(hMem);
    }
}

static bool parse_peer_ep(const char *s, sbx_peer_info_t *out) {
    if (!s || !s[0] || !out) return false;
    const char *colon = strrchr(s, ':');
    if (!colon) return false;
    memset(out, 0, sizeof(*out));
    size_t ilen = (size_t)(colon - s);
    if (ilen == 0 || ilen >= sizeof(out->active_ep.ip)) return false;
    memcpy(out->active_ep.ip, s, ilen);
    out->active_ep.port = (uint16_t)atoi(colon + 1);
    if (out->active_ep.port == 0) return false;
    out->lan_ep = out->active_ep;
    out->tier = SBX_CONN_LAN_DIRECT;
    snprintf(out->device_id, sizeof(out->device_id), "peer-%.*s-%u", 16, out->active_ep.ip, (unsigned)out->active_ep.port);
    snprintf(out->name, sizeof(out->name), "Pinned Peer (%s)", out->active_ep.ip);
    out->role = SBX_ROLE_STORAGE;
    return true;
}

static void load_win_extras(void) {
    char path[SBX_MAX_PATH];
    snprintf(path, sizeof(path), "%s\\win_extra.kv", g_app.data_dir);
    FILE *f = fopen(path, "rb");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == '\n')) line[--n] = '\0';
        if (strncmp(line, "manual_peer=", 12) == 0) {
            snprintf(g_app.manual_peer, sizeof(g_app.manual_peer), "%s", line + 12);
        }
    }
    fclose(f);
}

static void save_win_extras(void) {
    sbx_mkdir_p(g_app.data_dir);
    char path[SBX_MAX_PATH];
    snprintf(path, sizeof(path), "%s\\win_extra.kv", g_app.data_dir);
    FILE *f = fopen(path, "wb");
    if (!f) return;
    fprintf(f, "manual_peer=%s\n", g_app.manual_peer);
    fclose(f);
}

static bool is_node_configured(void) {
    char path[SBX_MAX_PATH];
    snprintf(path, sizeof(path), "%s\\config.kv", g_app.data_dir);
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

/* ---------------- Sync Engine Lifecycle ---------------- */

static void update_tray_tooltip(const char *tip) {
    snprintf(g_app.nid.szTip, sizeof(g_app.nid.szTip), "%s", tip);
    Shell_NotifyIconA(NIM_MODIFY, &g_app.nid);
}

static sbx_err_t reload_engine(void) {
    EnterCriticalSection(&g_app.lock);
    if (g_app.node) {
        sbx_node_close(g_app.node);
        g_app.node = NULL;
    }
    sbx_err_t err = sbx_node_open(g_app.data_dir, -1, &g_app.node);
    if (err == SBX_OK && g_app.node) {
        sbx_peer_info_t pi;
        if (parse_peer_ep(g_app.manual_peer, &pi)) {
            sbx_node_add_peer(g_app.node, &pi);
        }
        /* Re-apply Explorer folder icon badges to all enabled folders */
        const sbx_node_cfg_t *cfg = sbx_node_config(g_app.node);
        for (size_t i = 0; i < cfg->folder_count; i++) {
            sbx_win_apply_folder_badge(cfg->folders[i].local_path);
        }
    }
    LeaveCriticalSection(&g_app.lock);

    if (err == SBX_OK) {
        post_log("Syncbox engine started.");
        if (g_app.sync_wake_ev) SetEvent(g_app.sync_wake_ev);
    } else {
        char msg[256];
        snprintf(msg, sizeof(msg), "Engine not active (%s) — open Settings to configure.", sbx_err_str(err));
        post_log(msg);
    }
    if (g_app.hMain) PostMessageA(g_app.hMain, WM_SBX_REFRESH, 0, 0);
    return err;
}

static DWORD WINAPI sync_worker_proc(LPVOID arg) {
    (void)arg;
    while (InterlockedCompareExchange(&g_app.running, 1, 1) == 1) {
        if (InterlockedCompareExchange(&g_app.paused, 0, 0) == 0) {
            EnterCriticalSection(&g_app.lock);
            sbx_node_t *node = g_app.node;
            if (node) {
                InterlockedExchange(&g_app.syncing, 1);
                if (g_app.hMain) PostMessageA(g_app.hMain, WM_SBX_REFRESH, 0, 0);

                (void)sbx_node_discover_and_punch(node);
                sbx_err_t err = sbx_node_sync_once(node);
                g_app.last_sync_ms = sbx_now_ms();

                InterlockedExchange(&g_app.syncing, 0);
                if (err != SBX_OK) {
                    char msg[192];
                    snprintf(msg, sizeof(msg), "Sync cycle warning: %s", sbx_err_str(err));
                    post_log(msg);
                }
            }
            LeaveCriticalSection(&g_app.lock);
            if (g_app.hMain) PostMessageA(g_app.hMain, WM_SBX_REFRESH, 0, 0);
        }
        WaitForSingleObject(g_app.sync_wake_ev, 5000);
    }
    return 0;
}

/* ---------------- Refresh Main UI ---------------- */

static const char *tier_str(sbx_conn_tier_t t) {
    switch (t) {
        case SBX_CONN_LAN_DIRECT: return "LAN Direct";
        case SBX_CONN_WAN_PUNCHED: return "UDP Punched (P2P)";
        case SBX_CONN_RELAY: return "Cloudflare Relay";
        default: return "Discovered";
    }
}

static void refresh_ui(void) {
    if (!g_app.hMain) return;

    bool paused = InterlockedCompareExchange(&g_app.paused, 0, 0) != 0;
    bool syncing = InterlockedCompareExchange(&g_app.syncing, 0, 0) != 0;
    SetWindowTextA(g_app.hBtnPause, paused ? "Resume Sync" : "Pause Sync");

    EnterCriticalSection(&g_app.lock);
    sbx_node_t *node = g_app.node;

    if (!node) {
        SetWindowTextA(g_app.hStatus, "Not configured — click Settings to generate/import your Vault Key.");
        update_tray_tooltip("Syncbox — Setup required");
        ListView_DeleteAllItems(g_app.hListFolders);
        ListView_DeleteAllItems(g_app.hListPeers);
        LeaveCriticalSection(&g_app.lock);
        return;
    }

    const sbx_node_cfg_t *cfg = sbx_node_config(node);
    sbx_store_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    (void)sbx_store_stats(sbx_node_store(node), &stats);

    sbx_peer_info_t peers[SBX_MAX_PEERS];
    size_t peer_cnt = sbx_node_get_peers(node, peers, SBX_MAX_PEERS);

    char used_s[32], quota_s[32];
    fmt_bytes(stats.used_bytes, used_s, sizeof(used_s));
    if (stats.quota_bytes > 0) fmt_bytes(stats.quota_bytes, quota_s, sizeof(quota_s));
    else snprintf(quota_s, sizeof(quota_s), "Unlimited");

    char status_line[512];
    snprintf(status_line, sizeof(status_line),
             "%s  |  Device: %s (%s)  |  UDP :%u  |  Peers: %zu  |  Cache/Store: %s / %s",
             paused ? "PAUSED" : (syncing ? "SYNCING..." : "ACTIVE"),
             cfg->name,
             sbx_role_str(cfg->role),
             (unsigned)sbx_udp_peer_port(sbx_node_udp(node)),
             peer_cnt,
             used_s,
             quota_s);
    SetWindowTextA(g_app.hStatus, status_line);

    char tip[128];
    snprintf(tip, sizeof(tip), "Syncbox (%s) — %zu folder(s), %zu peer(s)",
             paused ? "Paused" : (syncing ? "Syncing" : "Synced"),
             cfg->folder_count, peer_cnt);
    update_tray_tooltip(tip);

    /* Populate Folders ListView */
    int prev_sel = ListView_GetNextItem(g_app.hListFolders, -1, LVNI_SELECTED);
    ListView_DeleteAllItems(g_app.hListFolders);
    for (size_t i = 0; i < cfg->folder_count; i++) {
        LVITEMA item;
        memset(&item, 0, sizeof(item));
        item.mask = LVIF_TEXT;
        item.iItem = (int)i;
        item.pszText = (LPSTR)cfg->folders[i].folder_id;
        ListView_InsertItem(g_app.hListFolders, &item);

        ListView_SetItemText(g_app.hListFolders, (int)i, 1, (LPSTR)cfg->folders[i].name);
        ListView_SetItemText(g_app.hListFolders, (int)i, 2, (LPSTR)cfg->folders[i].local_path);
        bool has_badge = sbx_win_has_folder_badge(cfg->folders[i].local_path);
        ListView_SetItemText(g_app.hListFolders, (int)i, 3,
                             (LPSTR)(has_badge ? "Active (Explorer Icon)" : "Pending"));
    }
    if (prev_sel >= 0 && prev_sel < (int)cfg->folder_count) {
        ListView_SetItemState(g_app.hListFolders, prev_sel, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }

    /* Populate Peers ListView */
    ListView_DeleteAllItems(g_app.hListPeers);
    for (size_t i = 0; i < peer_cnt; i++) {
        LVITEMA item;
        memset(&item, 0, sizeof(item));
        item.mask = LVIF_TEXT;
        item.iItem = (int)i;
        item.pszText = (LPSTR)(peers[i].name[0] ? peers[i].name : peers[i].device_id);
        ListView_InsertItem(g_app.hListPeers, &item);

        ListView_SetItemText(g_app.hListPeers, (int)i, 1, (LPSTR)sbx_role_str(peers[i].role));
        ListView_SetItemText(g_app.hListPeers, (int)i, 2, (LPSTR)tier_str(peers[i].tier));

        char ep[96];
        if (peers[i].active_ep.ip[0] && peers[i].active_ep.port) {
            snprintf(ep, sizeof(ep), "%s:%u", peers[i].active_ep.ip, (unsigned)peers[i].active_ep.port);
        } else if (peers[i].lan_ep.ip[0] && peers[i].lan_ep.port) {
            snprintf(ep, sizeof(ep), "%s:%u", peers[i].lan_ep.ip, (unsigned)peers[i].lan_ep.port);
        } else {
            snprintf(ep, sizeof(ep), "via coordinator");
        }
        ListView_SetItemText(g_app.hListPeers, (int)i, 3, ep);

        char stor[64];
        if (peers[i].quota_bytes > 0) {
            char pu[24], pq[24];
            fmt_bytes(peers[i].used_bytes, pu, sizeof(pu));
            fmt_bytes(peers[i].quota_bytes, pq, sizeof(pq));
            snprintf(stor, sizeof(stor), "%s / %s", pu, pq);
        } else if (peers[i].used_bytes > 0) {
            fmt_bytes(peers[i].used_bytes, stor, sizeof(stor));
        } else {
            snprintf(stor, sizeof(stor), "-");
        }
        ListView_SetItemText(g_app.hListPeers, (int)i, 4, stor);
    }

    LeaveCriticalSection(&g_app.lock);
}

/* ---------------- Folder Picker & Actions ---------------- */

static void sanitize_folder_id(const char *name, char *out, size_t cap) {
    size_t w = 0;
    for (size_t i = 0; name[i] && w + 1 < cap; i++) {
        unsigned char c = (unsigned char)name[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) out[w++] = (char)c;
        else if (c >= 'A' && c <= 'Z') out[w++] = (char)(c - 'A' + 'a');
        else if (w > 0 && out[w - 1] != '-') out[w++] = '-';
    }
    while (w > 0 && out[w - 1] == '-') w--;
    if (w == 0) snprintf(out, cap, "folder-%llu", (unsigned long long)(sbx_now_sec() % 100000));
    else out[w] = '\0';
}

static void on_add_folder(HWND hwnd) {
    if (!is_node_configured()) {
        MessageBoxA(hwnd, "Please configure your Vault Key in Settings first.", "Syncbox", MB_OK | MB_ICONINFORMATION);
        return;
    }

    BROWSEINFOA bi;
    memset(&bi, 0, sizeof(bi));
    bi.hwndOwner = hwnd;
    bi.lpszTitle = "Select a local folder to synchronize with Syncbox:";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_USENEWUI;

    LPITEMIDLIST pidl = SHBrowseForFolderA(&bi);
    if (!pidl) return;

    char folder_path[MAX_PATH] = {0};
    bool ok = SHGetPathFromIDListA(pidl, folder_path) != FALSE;
    CoTaskMemFree(pidl);
    if (!ok || !folder_path[0]) return;

    /* Derive display name & folder_id from directory basename */
    const char *base = strrchr(folder_path, '\\');
    if (!base) base = strrchr(folder_path, '/');
    const char *name = (base && base[1]) ? (base + 1) : folder_path;

    char folder_id[128];
    sanitize_folder_id(name, folder_id, sizeof(folder_id));

    sbx_err_t err = sbx_node_folder_add(g_app.data_dir, folder_id, name, folder_path);
    if (err != SBX_OK) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Failed to enable folder: %s", sbx_err_str(err));
        MessageBoxA(hwnd, msg, "Syncbox Error", MB_OK | MB_ICONERROR);
        return;
    }

    sbx_win_apply_folder_badge(folder_path);

    char logmsg[512];
    snprintf(logmsg, sizeof(logmsg), "Enabled folder '%s' (%s) with Explorer Syncbox badge.", name, folder_path);
    post_log(logmsg);

    reload_engine();
}

static void on_remove_folder(HWND hwnd) {
    int sel = ListView_GetNextItem(g_app.hListFolders, -1, LVNI_SELECTED);
    if (sel < 0) {
        MessageBoxA(hwnd, "Select a folder in the list first.", "Syncbox", MB_OK | MB_ICONINFORMATION);
        return;
    }

    char folder_id[128] = {0};
    char folder_path[SBX_MAX_PATH] = {0};
    ListView_GetItemText(g_app.hListFolders, sel, 0, folder_id, sizeof(folder_id));
    ListView_GetItemText(g_app.hListFolders, sel, 2, folder_path, sizeof(folder_path));

    char prompt[512];
    snprintf(prompt, sizeof(prompt),
             "Stop syncing '%s'?\n\nYour local files will NOT be deleted, and the Syncbox Explorer icon badge will be removed.",
             folder_path);
    if (MessageBoxA(hwnd, prompt, "Remove Synced Folder", MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }

    sbx_node_folder_remove(g_app.data_dir, folder_id);
    sbx_win_remove_folder_badge(folder_path);

    char logmsg[512];
    snprintf(logmsg, sizeof(logmsg), "Disabled folder '%s' and removed Explorer icon badge.", folder_id);
    post_log(logmsg);

    reload_engine();
}

static void on_open_selected_folder(HWND hwnd) {
    int sel = ListView_GetNextItem(g_app.hListFolders, -1, LVNI_SELECTED);
    if (sel < 0) return;
    char folder_path[SBX_MAX_PATH] = {0};
    ListView_GetItemText(g_app.hListFolders, sel, 2, folder_path, sizeof(folder_path));
    ShellExecuteA(hwnd, "open", folder_path, NULL, NULL, SW_SHOWNORMAL);
}

static void on_copy_share_key(HWND hwnd) {
    int sel = ListView_GetNextItem(g_app.hListFolders, -1, LVNI_SELECTED);
    if (sel < 0) {
        MessageBoxA(hwnd, "Select a folder first.", "Syncbox", MB_OK | MB_ICONINFORMATION);
        return;
    }
    char folder_id[128] = {0};
    ListView_GetItemText(g_app.hListFolders, sel, 0, folder_id, sizeof(folder_id));

    char fk_b64[64] = {0};
    sbx_err_t err = SBX_ERR_NO_KEY;
    EnterCriticalSection(&g_app.lock);
    if (g_app.node) {
        err = sbx_node_folder_share_key(g_app.node, folder_id, fk_b64);
    }
    LeaveCriticalSection(&g_app.lock);

    if (err != SBX_OK) {
        MessageBoxA(hwnd, "Share key unavailable (pure storage nodes do not hold decryption keys).",
                    "Syncbox", MB_OK | MB_ICONWARNING);
        return;
    }

    char frag[128];
    snprintf(frag, sizeof(frag), "#k=%s", fk_b64);
    copy_text_to_clipboard(hwnd, frag);

    char msg[512];
    snprintf(msg, sizeof(msg),
             "Copied zero-knowledge folder key to clipboard:\n\n%s\n\n"
             "Only this folder ('%s') can be decrypted with this key; your Vault Master Key and other folders stay private.",
             frag, folder_id);
    MessageBoxA(hwnd, msg, "Zero-Knowledge Share Key Copied", MB_OK | MB_ICONINFORMATION);
}

static void open_web_viewer(HWND hwnd) {
    char url[256] = SBX_DEFAULT_COORDINATOR;
    EnterCriticalSection(&g_app.lock);
    if (g_app.node && sbx_node_config(g_app.node)->coordinator_url[0]) {
        snprintf(url, sizeof(url), "%s", sbx_node_config(g_app.node)->coordinator_url);
    }
    LeaveCriticalSection(&g_app.lock);
    ShellExecuteA(hwnd, "open", url, NULL, NULL, SW_SHOWNORMAL);
}

/* ---------------- Settings & First-Run Setup Window ---------------- */

typedef struct {
    HWND hName, hRole, hPhrase, hVaultId, hQuota, hPeer, hCoord, hToken;
} settings_ui_t;

static settings_ui_t g_set;
static HWND g_hSettingsWnd = NULL;

static HWND make_ctrl(HWND parent, const char *cls, const char *text, DWORD style,
                      int x, int y, int w, int h, int id) {
    HWND c = CreateWindowExA(0, cls, text, WS_CHILD | WS_VISIBLE | style,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, g_app.hInst, NULL);
    SendMessageA(c, WM_SETFONT, (WPARAM)g_app.hFont, TRUE);
    return c;
}

static LRESULT CALLBACK settings_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            int y = 14;
            make_ctrl(hwnd, "STATIC", "Device Name:", 0, 16, y + 3, 130, 20, 0);
            g_set.hName = make_ctrl(hwnd, "EDIT", "", WS_BORDER | ES_AUTOHSCROLL, 150, y, 360, 24, IDC_SET_NAME);
            y += 34;

            make_ctrl(hwnd, "STATIC", "Node Role:", 0, 16, y + 3, 130, 20, 0);
            g_set.hRole = make_ctrl(hwnd, "COMBOBOX", "", CBS_DROPDOWNLIST | WS_VSCROLL, 150, y, 360, 120, IDC_SET_ROLE);
            SendMessageA(g_set.hRole, CB_ADDSTRING, 0, (LPARAM)"Sync Client (encrypt & sync folders)");
            SendMessageA(g_set.hRole, CB_ADDSTRING, 0, (LPARAM)"Storage Node (zero-knowledge encrypted blobs only)");
            SendMessageA(g_set.hRole, CB_ADDSTRING, 0, (LPARAM)"Both (Sync Client + Encrypted Storage)");
            y += 34;

            make_ctrl(hwnd, "STATIC", "Vault Phrase:", 0, 16, y + 3, 130, 20, 0);
            g_set.hPhrase = make_ctrl(hwnd, "EDIT", "", WS_BORDER | ES_AUTOHSCROLL, 150, y, 250, 24, IDC_SET_PHRASE);
            make_ctrl(hwnd, "BUTTON", "Generate Key", BS_PUSHBUTTON, 408, y, 102, 24, IDC_SET_KEYGEN);
            y += 34;

            make_ctrl(hwnd, "STATIC", "Public Vault ID:", 0, 16, y + 3, 130, 20, 0);
            g_set.hVaultId = make_ctrl(hwnd, "EDIT", "", WS_BORDER | ES_AUTOHSCROLL, 150, y, 360, 24, IDC_SET_VAULTID);
            y += 34;

            make_ctrl(hwnd, "STATIC", "Storage Quota:", 0, 16, y + 3, 130, 20, 0);
            g_set.hQuota = make_ctrl(hwnd, "EDIT", "0", WS_BORDER | ES_AUTOHSCROLL, 150, y, 140, 24, IDC_SET_QUOTA);
            make_ctrl(hwnd, "STATIC", "(e.g. 100G, 500M, or 0 for unlimited)", 0, 298, y + 3, 220, 20, 0);
            y += 34;

            make_ctrl(hwnd, "STATIC", "Direct Peer (opt):", 0, 16, y + 3, 130, 20, 0);
            g_set.hPeer = make_ctrl(hwnd, "EDIT", "", WS_BORDER | ES_AUTOHSCROLL, 150, y, 360, 24, IDC_SET_PEER);
            y += 28;
            make_ctrl(hwnd, "STATIC", "Example: 192.168.1.50:47778 (Orange Pi LAN/WAN UDP endpoint)", 0, 150, y, 360, 18, 0);
            y += 26;

            make_ctrl(hwnd, "STATIC", "Coordinator URL:", 0, 16, y + 3, 130, 20, 0);
            g_set.hCoord = make_ctrl(hwnd, "EDIT", SBX_DEFAULT_COORDINATOR, WS_BORDER | ES_AUTOHSCROLL, 150, y, 360, 24, IDC_SET_COORD);
            y += 34;

            make_ctrl(hwnd, "STATIC", "Device Token:", 0, 16, y + 3, 130, 20, 0);
            g_set.hToken = make_ctrl(hwnd, "EDIT", "", WS_BORDER | ES_AUTOHSCROLL, 150, y, 360, 24, IDC_SET_TOKEN);
            y += 42;

            make_ctrl(hwnd, "BUTTON", "Save & Apply", BS_DEFPUSHBUTTON, 296, y, 104, 28, IDC_SET_SAVE);
            make_ctrl(hwnd, "BUTTON", "Cancel", BS_PUSHBUTTON, 408, y, 102, 28, IDC_SET_CANCEL);

            /* Pre-populate from current config or defaults */
            char comp_name[128] = "windows-pc";
            DWORD cn_len = sizeof(comp_name);
            GetComputerNameA(comp_name, &cn_len);

            EnterCriticalSection(&g_app.lock);
            if (g_app.node) {
                const sbx_node_cfg_t *cfg = sbx_node_config(g_app.node);
                SetWindowTextA(g_set.hName, cfg->name[0] ? cfg->name : comp_name);
                int ridx = (cfg->role == SBX_ROLE_STORAGE) ? 1 : (cfg->role == SBX_ROLE_BOTH ? 2 : 0);
                SendMessageA(g_set.hRole, CB_SETCURSEL, (WPARAM)ridx, 0);
                if (cfg->has_vault_key) {
                    char phrase[SBX_PHRASE_MAX_LEN];
                    if (sbx_encode_pairing_phrase(cfg->vault_keys.master_key, phrase, sizeof(phrase)) == SBX_OK) {
                        SetWindowTextA(g_set.hPhrase, phrase);
                    }
                }
                SetWindowTextA(g_set.hVaultId, cfg->vault_id_hex);
                char qbuf[32];
                snprintf(qbuf, sizeof(qbuf), "%llu", (unsigned long long)cfg->quota_bytes);
                SetWindowTextA(g_set.hQuota, qbuf);
                SetWindowTextA(g_set.hCoord, cfg->coordinator_url[0] ? cfg->coordinator_url : SBX_DEFAULT_COORDINATOR);
                SetWindowTextA(g_set.hToken, cfg->auth_token);
            } else {
                SetWindowTextA(g_set.hName, comp_name);
                SendMessageA(g_set.hRole, CB_SETCURSEL, 0, 0);
                SetWindowTextA(g_set.hCoord, SBX_DEFAULT_COORDINATOR);
            }
            LeaveCriticalSection(&g_app.lock);
            SetWindowTextA(g_set.hPeer, g_app.manual_peer);
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (id == IDC_SET_KEYGEN) {
                sbx_vault_keys_t vk;
                if (sbx_vault_keygen(&vk) == SBX_OK) {
                    char phrase[SBX_PHRASE_MAX_LEN];
                    sbx_encode_pairing_phrase(vk.master_key, phrase, sizeof(phrase));
                    SetWindowTextA(g_set.hPhrase, phrase);
                    SetWindowTextA(g_set.hVaultId, vk.vault_id_hex);
                    copy_text_to_clipboard(hwnd, phrase);
                    sbx_vault_wipe(&vk);
                    MessageBoxA(hwnd,
                                "Generated a new Vault Master Key and copied the Pairing Phrase to your clipboard!\n\n"
                                "Save this phrase safely to pair your other devices or unlock the Web Viewer.\n"
                                "Use ONLY the Public Vault ID on pure Storage Nodes (Orange Pi).",
                                "Vault Key Generated", MB_OK | MB_ICONINFORMATION);
                }
                return 0;
            }
            if (id == IDC_SET_SAVE) {
                char name[128], phrase[SBX_PHRASE_MAX_LEN], vid[128], quota_s[64], peer[128], coord[256], token[256];
                GetWindowTextA(g_set.hName, name, sizeof(name));
                GetWindowTextA(g_set.hPhrase, phrase, sizeof(phrase));
                GetWindowTextA(g_set.hVaultId, vid, sizeof(vid));
                GetWindowTextA(g_set.hQuota, quota_s, sizeof(quota_s));
                GetWindowTextA(g_set.hPeer, peer, sizeof(peer));
                GetWindowTextA(g_set.hCoord, coord, sizeof(coord));
                GetWindowTextA(g_set.hToken, token, sizeof(token));

                int ridx = (int)SendMessageA(g_set.hRole, CB_GETCURSEL, 0, 0);
                sbx_role_t role = (ridx == 1) ? SBX_ROLE_STORAGE : (ridx == 2 ? SBX_ROLE_BOTH : SBX_ROLE_CLIENT);

                if (role != SBX_ROLE_STORAGE && !phrase[0]) {
                    MessageBoxA(hwnd, "Sync Client / Both roles require a Vault Pairing Phrase (click Generate Key or paste yours).",
                                "Missing Vault Key", MB_OK | MB_ICONWARNING);
                    return 0;
                }

                uint64_t quota = 0;
                if (quota_s[0] && sbx_parse_size(quota_s, &quota) != SBX_OK) {
                    MessageBoxA(hwnd, "Invalid quota format. Use values like 100G, 500M, or 0.",
                                "Invalid Quota", MB_OK | MB_ICONWARNING);
                    return 0;
                }

                sbx_err_t err = sbx_node_init(
                    g_app.data_dir,
                    name[0] ? name : "windows-pc",
                    role,
                    role == SBX_ROLE_STORAGE ? NULL : phrase,
                    vid[0] ? vid : NULL,
                    quota,
                    coord,
                    token
                );
                if (err != SBX_OK) {
                    char emsg[256];
                    snprintf(emsg, sizeof(emsg), "Configuration error: %s\n(Check your Pairing Phrase for typos.)", sbx_err_str(err));
                    MessageBoxA(hwnd, emsg, "Syncbox Settings Error", MB_OK | MB_ICONERROR);
                    return 0;
                }

                snprintf(g_app.manual_peer, sizeof(g_app.manual_peer), "%s", peer);
                save_win_extras();

                reload_engine();
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_SET_CANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }

        case WM_DESTROY:
            g_hSettingsWnd = NULL;
            return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void open_settings_dialog(HWND owner) {
    if (g_hSettingsWnd && IsWindow(g_hSettingsWnd)) {
        SetForegroundWindow(g_hSettingsWnd);
        return;
    }
    g_hSettingsWnd = CreateWindowExA(
        WS_EX_DLGMODALFRAME,
        SETTINGS_WND_CLASS,
        "Syncbox Setup & Settings",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT, CW_USEDEFAULT, 545, 410,
        owner, NULL, g_app.hInst, NULL
    );
    ShowWindow(g_hSettingsWnd, SW_SHOW);
    UpdateWindow(g_hSettingsWnd);
}

/* ---------------- System Tray Context Menu ---------------- */

static void show_tray_menu(HWND hwnd) {
    HMENU menu = CreatePopupMenu();
    bool paused = InterlockedCompareExchange(&g_app.paused, 0, 0) != 0;
    bool autostart = sbx_win_is_autostart_enabled();

    AppendMenuA(menu, MF_STRING, IDM_TRAY_OPEN, "Open Syncbox");
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING, IDM_TRAY_SYNC, "Sync Now");
    AppendMenuA(menu, MF_STRING, IDM_TRAY_PAUSE, paused ? "Resume Sync" : "Pause Sync");
    AppendMenuA(menu, MF_STRING, IDM_TRAY_WEB, "Open Web Viewer (syncbox.jcnossen.nl)");
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING | (autostart ? MF_CHECKED : MF_UNCHECKED), IDM_TRAY_AUTOSTART, "Start with Windows");
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING, IDM_TRAY_EXIT, "Exit Syncbox");

    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, hwnd, NULL);
    DestroyMenu(menu);
}

/* ---------------- Main Window Procedure ---------------- */

static void init_listview_col(HWND lv, int idx, const char *title, int width) {
    LVCOLUMNA col;
    memset(&col, 0, sizeof(col));
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.pszText = (LPSTR)title;
    col.cx = width;
    col.iSubItem = idx;
    ListView_InsertColumn(lv, idx, &col);
}

static LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            g_app.hMain = hwnd;

            /* Top status & action bar */
            g_app.hStatus = make_ctrl(hwnd, "STATIC", "Starting Syncbox...", 0, 14, 14, 740, 22, IDC_STATUS_LABEL);
            SendMessageA(g_app.hStatus, WM_SETFONT, (WPARAM)g_app.hFontBold, TRUE);

            make_ctrl(hwnd, "BUTTON", "Sync Now", BS_PUSHBUTTON, 14, 42, 96, 26, IDC_BTN_SYNC_NOW);
            g_app.hBtnPause = make_ctrl(hwnd, "BUTTON", "Pause Sync", BS_PUSHBUTTON, 118, 42, 96, 26, IDC_BTN_PAUSE);
            make_ctrl(hwnd, "BUTTON", "Settings...", BS_PUSHBUTTON, 222, 42, 96, 26, IDC_BTN_SETTINGS);
            make_ctrl(hwnd, "BUTTON", "Open Web Viewer", BS_PUSHBUTTON, 326, 42, 130, 26, IDC_BTN_WEB);

            /* Synced Folders section */
            HWND lblF = make_ctrl(hwnd, "STATIC", "Synced Local Folders (Explorer Badge Enabled Automatically)", 0, 14, 80, 460, 20, 0);
            SendMessageA(lblF, WM_SETFONT, (WPARAM)g_app.hFontBold, TRUE);

            g_app.hListFolders = CreateWindowExA(
                WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                14, 102, 746, 155, hwnd, (HMENU)(INT_PTR)IDC_LIST_FOLDERS, g_app.hInst, NULL
            );
            ListView_SetExtendedListViewStyle(g_app.hListFolders, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
            init_listview_col(g_app.hListFolders, 0, "Folder ID", 120);
            init_listview_col(g_app.hListFolders, 1, "Name", 130);
            init_listview_col(g_app.hListFolders, 2, "Local Path", 340);
            init_listview_col(g_app.hListFolders, 3, "Explorer Badge", 150);

            make_ctrl(hwnd, "BUTTON", "+ Enable Folder...", BS_PUSHBUTTON, 14, 264, 130, 26, IDC_BTN_ADD_FOLDER);
            make_ctrl(hwnd, "BUTTON", "Remove Folder", BS_PUSHBUTTON, 152, 264, 116, 26, IDC_BTN_REM_FOLDER);
            make_ctrl(hwnd, "BUTTON", "Open in Explorer", BS_PUSHBUTTON, 276, 264, 126, 26, IDC_BTN_OPEN_DIR);
            make_ctrl(hwnd, "BUTTON", "Copy #k= Share Key", BS_PUSHBUTTON, 410, 264, 148, 26, IDC_BTN_SHARE_KEY);

            /* Peers & Storage Nodes section */
            HWND lblP = make_ctrl(hwnd, "STATIC", "Connected Devices & Zero-Knowledge Storage Nodes", 0, 14, 304, 460, 20, 0);
            SendMessageA(lblP, WM_SETFONT, (WPARAM)g_app.hFontBold, TRUE);

            g_app.hListPeers = CreateWindowExA(
                WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
                14, 326, 746, 125, hwnd, (HMENU)(INT_PTR)IDC_LIST_PEERS, g_app.hInst, NULL
            );
            ListView_SetExtendedListViewStyle(g_app.hListPeers, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
            init_listview_col(g_app.hListPeers, 0, "Device", 150);
            init_listview_col(g_app.hListPeers, 1, "Role", 90);
            init_listview_col(g_app.hListPeers, 2, "Connection", 150);
            init_listview_col(g_app.hListPeers, 3, "Endpoint", 180);
            init_listview_col(g_app.hListPeers, 4, "Storage Used / Quota", 160);

            /* Activity Log */
            HWND lblL = make_ctrl(hwnd, "STATIC", "Activity Log", 0, 14, 462, 160, 20, 0);
            SendMessageA(lblL, WM_SETFONT, (WPARAM)g_app.hFontBold, TRUE);

            g_app.hLog = CreateWindowExA(
                WS_EX_CLIENTEDGE, "EDIT", "",
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
                14, 484, 746, 98, hwnd, (HMENU)(INT_PTR)IDC_EDIT_LOG, g_app.hInst, NULL
            );
            SendMessageA(g_app.hLog, WM_SETFONT, (WPARAM)g_app.hFont, TRUE);

            /* Register System Tray Icon */
            memset(&g_app.nid, 0, sizeof(g_app.nid));
            g_app.nid.cbSize = sizeof(g_app.nid);
            g_app.nid.hWnd = hwnd;
            g_app.nid.uID = 1;
            g_app.nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            g_app.nid.uCallbackMessage = WM_SBX_TRAY;
            g_app.nid.hIcon = LoadIconA(g_app.hInst, MAKEINTRESOURCEA(IDI_APP_ICON));
            snprintf(g_app.nid.szTip, sizeof(g_app.nid.szTip), "Syncbox — Zero-Knowledge P2P Sync");
            Shell_NotifyIconA(NIM_ADD, &g_app.nid);
            return 0;
        }

        case WM_SBX_TRAY: {
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            } else if (lp == WM_RBUTTONUP) {
                show_tray_menu(hwnd);
            }
            return 0;
        }

        case WM_SBX_REFRESH:
            refresh_ui();
            return 0;

        case WM_SBX_LOG: {
            char *s = (char *)lp;
            if (s) {
                append_log_ui(s);
                free(s);
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wp);
            switch (id) {
                case IDM_TRAY_OPEN:
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                    return 0;
                case IDC_BTN_SYNC_NOW:
                case IDM_TRAY_SYNC:
                    post_log("Triggering sync cycle...");
                    if (g_app.sync_wake_ev) SetEvent(g_app.sync_wake_ev);
                    return 0;
                case IDC_BTN_PAUSE:
                case IDM_TRAY_PAUSE: {
                    LONG p = InterlockedCompareExchange(&g_app.paused, 0, 0);
                    InterlockedExchange(&g_app.paused, p ? 0 : 1);
                    post_log(p ? "Sync resumed." : "Sync paused.");
                    refresh_ui();
                    return 0;
                }
                case IDC_BTN_SETTINGS:
                    open_settings_dialog(hwnd);
                    return 0;
                case IDC_BTN_WEB:
                case IDM_TRAY_WEB:
                    open_web_viewer(hwnd);
                    return 0;
                case IDC_BTN_ADD_FOLDER:
                    on_add_folder(hwnd);
                    return 0;
                case IDC_BTN_REM_FOLDER:
                    on_remove_folder(hwnd);
                    return 0;
                case IDC_BTN_OPEN_DIR:
                    on_open_selected_folder(hwnd);
                    return 0;
                case IDC_BTN_SHARE_KEY:
                    on_copy_share_key(hwnd);
                    return 0;
                case IDM_TRAY_AUTOSTART: {
                    bool cur = sbx_win_is_autostart_enabled();
                    sbx_win_set_autostart(!cur);
                    post_log(!cur ? "Enabled Start with Windows." : "Disabled Start with Windows.");
                    return 0;
                }
                case IDM_TRAY_EXIT:
                    DestroyWindow(hwnd);
                    return 0;
            }
            break;
        }

        case WM_CLOSE:
            /* Minimize to system tray instead of terminating background sync */
            ShowWindow(hwnd, SW_HIDE);
            return 0;

        case WM_DESTROY:
            Shell_NotifyIconA(NIM_DELETE, &g_app.nid);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmdLine, int nShowCmd) {
    (void)hPrev;
    memset(&g_app, 0, sizeof(g_app));
    g_app.hInst = hInst;
    InitializeCriticalSection(&g_app.lock);

    /* Ensure single instance per user */
    HANDLE hMutex = CreateMutexA(NULL, TRUE, "Local\\SyncboxDesktopTraySingleton");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowA(MAIN_WND_CLASS, NULL);
        if (existing) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        if (hMutex) CloseHandle(hMutex);
        return 0;
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    /* Default data directory: %LOCALAPPDATA%\Syncbox */
    char local_app[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathA(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, local_app))) {
        snprintf(g_app.data_dir, sizeof(g_app.data_dir), "%s\\Syncbox", local_app);
    } else {
        snprintf(g_app.data_dir, sizeof(g_app.data_dir), ".syncbox");
    }
    sbx_mkdir_p(g_app.data_dir);
    load_win_extras();

    bool start_minimized = (lpCmdLine && strstr(lpCmdLine, "--minimized") != NULL);

    g_app.hFont = CreateFontA(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");
    g_app.hFontBold = CreateFontA(-13, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = main_wnd_proc;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconA(hInst, MAKEINTRESOURCEA(IDI_APP_ICON));
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = MAIN_WND_CLASS;
    RegisterClassA(&wc);

    WNDCLASSA swc;
    memset(&swc, 0, sizeof(swc));
    swc.lpfnWndProc = settings_wnd_proc;
    swc.hInstance = hInst;
    swc.hIcon = wc.hIcon;
    swc.hCursor = wc.hCursor;
    swc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    swc.lpszClassName = SETTINGS_WND_CLASS;
    RegisterClassA(&swc);

    HWND hwnd = CreateWindowExA(
        0, MAIN_WND_CLASS, "Syncbox — Zero-Knowledge P2P Desktop",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 790, 635,
        NULL, NULL, hInst, NULL
    );

    if (!start_minimized) {
        ShowWindow(hwnd, nShowCmd);
        UpdateWindow(hwnd);
    }

    g_app.running = 1;
    g_app.sync_wake_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_app.sync_thread = CreateThread(NULL, 0, sync_worker_proc, NULL, 0, NULL);

    if (is_node_configured()) {
        reload_engine();
    } else {
        refresh_ui();
        open_settings_dialog(hwnd);
    }

    MSG m;
    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }

    InterlockedExchange(&g_app.running, 0);
    if (g_app.sync_wake_ev) SetEvent(g_app.sync_wake_ev);
    if (g_app.sync_thread) {
        WaitForSingleObject(g_app.sync_thread, 4000);
        CloseHandle(g_app.sync_thread);
    }
    if (g_app.sync_wake_ev) CloseHandle(g_app.sync_wake_ev);

    EnterCriticalSection(&g_app.lock);
    if (g_app.node) {
        sbx_node_close(g_app.node);
        g_app.node = NULL;
    }
    LeaveCriticalSection(&g_app.lock);
    DeleteCriticalSection(&g_app.lock);

    DeleteObject(g_app.hFont);
    DeleteObject(g_app.hFontBold);
    CoUninitialize();
    if (hMutex) CloseHandle(hMutex);
    return 0;
}
