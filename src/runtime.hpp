// SPDX-FileCopyrightText: 2026 Neptuwunium
//
// SPDX-License-Identifier: EUPL-1.2

#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <fstream>
#include <string_view>
#include <vector>

#include "signature_types.hpp"

namespace ktgl_hook {
	extern std::ofstream g_output;
	extern HMODULE g_game_module;

	constexpr std::string_view KTGL_VERSION = "1.0.0";

	auto
	load_rel_var(intptr_t ptr, int rel_address) -> void *;

	auto
	find_addresses(const hex_signature &signature) -> std::vector<intptr_t>;

	auto
	find_address(const hex_signature &signature, size_t limit = 1, int select = 0) -> intptr_t;

	auto
	create_hook(const std::string_view &name, LPVOID pointer, LPVOID detour, LPVOID *original) -> void;

	auto
	create_hook(const hex_signature &signature, LPVOID detour, LPVOID *original, size_t limit = 1, int select = 0) -> void;

	namespace runtime {
		auto
		init() -> void;
		auto
		fini() -> void;
	} // namespace runtime
} // namespace ktgl_hook
