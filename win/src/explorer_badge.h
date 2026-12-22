#ifndef SYNCBOX_WIN_EXPLORER_BADGE_H
#define SYNCBOX_WIN_EXPLORER_BADGE_H

#include <stdbool.h>

/* Apply the Syncbox folder icon badge in Windows Explorer using desktop.ini + SHChangeNotify.
 * Requires no Administrator privileges and refreshes Explorer immediately. */
bool sbx_win_apply_folder_badge(const char *folder_path);

/* Remove the Syncbox folder icon badge and restore the folder's standard Explorer icon. */
bool sbx_win_remove_folder_badge(const char *folder_path);

/* Check if a folder currently has the Syncbox desktop.ini badge enabled. */
bool sbx_win_has_folder_badge(const char *folder_path);

/* Manage Windows startup registry entry (HKCU\...\Run\Syncbox). */
bool sbx_win_is_autostart_enabled(void);
bool sbx_win_set_autostart(bool enable);

#endif /* SYNCBOX_WIN_EXPLORER_BADGE_H */
