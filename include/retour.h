#ifndef RETOUR_H
#define RETOUR_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RetourHook RetourHook;

/* Returns the last error message for the calling thread, or "". */
const char *retour_last_error(void);

/* Creates a hook. Returns NULL on error; free with retour_remove_hook. */
RetourHook *retour_create_hook(const void *target, const void *detour);

/* Resolves module/symbol and creates a hook. Returns NULL on error. */
RetourHook *retour_create_hook_api(const char *module, const char *symbol,
                                   const void *detour);

/* Each returns 0 on success, -1 on error. */
int retour_enable_hook(const RetourHook *hook);
int retour_disable_hook(const RetourHook *hook);

/* Returns non-zero when enabled. */
int retour_is_enabled(const RetourHook *hook);

/* Returns the trampoline or resolved target address. */
const void *retour_trampoline(const RetourHook *hook);
const void *retour_target(const RetourHook *hook);

/* Disables and frees a hook. NULL is a no-op. */
void retour_remove_hook(RetourHook *hook);

/* Enables/disables all live hooks; return 0 on success, -1 on error. */
int retour_enable_all(void);
int retour_disable_all(void);

#ifdef __cplusplus
}
#endif

#endif
