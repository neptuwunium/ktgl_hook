// SPDX-FileCopyrightText: 2026 Neptuwunium
//
// SPDX-License-Identifier: EUPL-1.2

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "runtime.hpp"

auto APIENTRY
DllMain(HMODULE, const DWORD reason, LPVOID) -> BOOL {
	if (reason == DLL_PROCESS_ATTACH) {
		ktgl_hook::runtime::init();
		ktgl_hook::g_output.flush();
	} else if (reason == DLL_PROCESS_DETACH) {
		ktgl_hook::runtime::fini();
	}

	return TRUE;
}
