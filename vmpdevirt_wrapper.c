/* vmpdevirt.exe - compatibility wrapper.
   The real implementation lives in VMProtectDumper.exe (subcommand "devirt").
   This wrapper re-execs the main exe with the subcommand prepended, waits for
   it and propagates the exit code, so old scripts keep working. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static const char *skip_dots(const char *p)
{
    while (*p && (p[0] == '.' || p[0] == '\\')) p++;
    return p;
}

static char *last_sep(char *p)
{
    char *a = strrchr(p, '\\');
    char *b = strrchr(p, '/');
    return (a > b) ? a : b;
}

int main(int argc, char **argv)
{
    char self[MAX_PATH + 16];
    DWORD n = GetModuleFileNameA(NULL, self, MAX_PATH);
    if (!n || n >= MAX_PATH) {
        fprintf(stderr, "vmpdevirt: cannot locate self\n");
        return 1;
    }
    char *sep = last_sep(self);
    if (sep) *(sep + 1) = 0;

    char exe[MAX_PATH + 16];
    snprintf(exe, sizeof(exe), "%sVMProtectDumper.exe", self);

    if (GetFileAttributesA(exe) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "vmpdevirt: VMProtectDumper.exe not found next to %s\n",
                skip_dots(self));
        fprintf(stderr, "vmpdevirt: keep the two exes in the same directory.\n");
        return 1;
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    char *cmd = (char *)malloc(64 + (DWORD)strlen(exe));
    if (!cmd) return 1;
    snprintf(cmd, 64 + strlen(exe), "\"%s\" devirt", exe);
    for (int i = 1; i < argc; i++) {
        DWORD cur = (DWORD)strlen(cmd);
        DWORD need = cur + 4 + (DWORD)strlen(argv[i]);
        cmd = (char *)realloc(cmd, need + 4);
        if (!cmd) return 1;
        snprintf(cmd + cur, need + 4 - cur, " \"%s\"", argv[i]);
    }

    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "vmpdevirt: CreateProcess failed (error %lu)\n",
                (unsigned long)GetLastError());
        free(cmd);
        return 1;
    }
    free(cmd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}
