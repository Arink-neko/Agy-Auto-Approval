#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include <stdlib.h>

static int is_hook_invocation(int argc, wchar_t **argv) {
    return (argc >= 2 && wcscmp(argv[1], L"hook") == 0);
}

static const wchar_t *skip_argv0(const wchar_t *cmd) {
    if (!cmd) return L"";
    while (*cmd == L' ' || *cmd == L'\t') cmd++;
    if (*cmd == L'"') {
        cmd++;
        while (*cmd && *cmd != L'"') cmd++;
        if (*cmd == L'"') cmd++;
    } else {
        while (*cmd && *cmd != L' ' && *cmd != L'\t') cmd++;
    }
    return cmd;
}

static int resolve_python_exe(wchar_t *out, DWORD out_len) {
    DWORD env_len = GetEnvironmentVariableW(L"AGY_AUTO_APPROVAL_PYTHON", out, out_len);
    if (env_len > 0 && env_len < out_len && GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES) {
        return 1;
    }
    if (SearchPathW(NULL, L"python.exe", NULL, out_len, out, NULL) > 0) {
        return 1;
    }
    if (SearchPathW(NULL, L"py.exe", NULL, out_len, out, NULL) > 0) {
        return 1;
    }
    return 0;
}

static int resolve_script_path(wchar_t *out, DWORD out_len) {
    wchar_t exe_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return 0;

    // 剥离 bin\agy-auto-approval.exe 两级目录得到根目录
    wchar_t *slash = wcsrchr(exe_path, L'\\');
    if (!slash) return 0;
    *slash = L'\0';
    slash = wcsrchr(exe_path, L'\\');
    if (slash) *slash = L'\0';

    int written = swprintf(out, out_len, L"%ls\\src\\agy_auto_approval.py", exe_path);
    return (written > 0 && (DWORD)written < out_len);
}

int wmain(int argc, wchar_t **argv) {
    SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
    SetEnvironmentVariableW(L"PYTHONIOENCODING", L"utf-8");

    int is_hook = is_hook_invocation(argc, argv);
    wchar_t py_exe[MAX_PATH] = {0};
    wchar_t script_path[MAX_PATH] = {0};

    if (!resolve_python_exe(py_exe, MAX_PATH) || !resolve_script_path(script_path, MAX_PATH)) {
        fwprintf(stderr, L"agy-auto-approval launcher could not locate python.exe or agy_auto_approval.py\n");
        if (is_hook) {
            printf("{\"decision\":\"force_ask\",\"reason\":\"[Agy-Auto-Approval 需人工确认] 未找到 Python 或核心脚本，已安全回退人工确认\"}\n");
            fflush(stdout);
            return 0;
        }
        return 1;
    }

    const wchar_t *rest = skip_argv0(GetCommandLineW());
    size_t len = wcslen(py_exe) + wcslen(script_path) + wcslen(rest) + 32;
    wchar_t *cmdline = (wchar_t *)calloc(len, sizeof(wchar_t));
    if (!cmdline) return 1;

    swprintf(cmdline, len, L"\"%ls\" -X utf8 \"%ls\"%ls", py_exe, script_path, rest);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    BOOL ok = CreateProcessW(py_exe, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    free(cmdline);

    if (!ok) {
        DWORD err = GetLastError();
        fwprintf(stderr, L"agy-auto-approval launcher failed to start python (err=%lu)\n", (unsigned long)err);
        if (is_hook) {
            printf("{\"decision\":\"force_ask\",\"reason\":\"[Agy-Auto-Approval 需人工确认] 门控内部异常，已安全回退人工确认\"}\n");
            fflush(stdout);
            return 0;
        }
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exit_code != 0 && is_hook) {
        printf("{\"decision\":\"force_ask\",\"reason\":\"[Agy-Auto-Approval 需人工确认] 门控内部异常，已安全回退人工确认\"}\n");
        fflush(stdout);
        return 0;
    }
    return (int)exit_code;
}
