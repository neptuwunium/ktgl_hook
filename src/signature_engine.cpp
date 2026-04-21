// SPDX-FileCopyrightText: 2026 Neptuwunium
//
// SPDX-License-Identifier: EUPL-1.2

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <psapi.h>
#include <string_view>
#include <vector>

#include "signature_engine.hpp"
#include "signature_types.hpp"

#pragma clang diagnostic push
#pragma ide diagnostic ignored "cppcoreguidelines-pro-bounds-pointer-arithmetic"

auto
ktgl_hook::scan(const HMODULE module, const hex_signature &signature) -> std::vector<intptr_t> {
	std::vector<intptr_t> results;

	MODULEINFO module_info;
	if (!GetModuleInformation(GetCurrentProcess(), module, &module_info, sizeof(module_info))) {
		return results;
	}

	const auto *start = reinterpret_cast<uint8_t *>(module);
	const auto *module_end = start + module_info.SizeOfImage;
	const auto *cur = start;

	while (cur < module_end) {
		// get the memory information
		MEMORY_BASIC_INFORMATION mem;
		if (VirtualQuery(cur, &mem, sizeof(mem)) == 0u || mem.State != MEM_COMMIT || (mem.Protect & PAGE_GUARD) != 0u) {
			break;
		}

		auto *begin = static_cast<uint8_t *>(mem.BaseAddress);
		auto *end = begin + mem.RegionSize;

		// search for the signature
		auto found = std::search(begin, end, signature.signature.begin(), signature.signature.begin() + signature.size);
		while (found < end && found >= begin) {
			results.push_back(reinterpret_cast<intptr_t>(found));
			found = std::search(found + signature.size, end, signature.signature.begin(), signature.signature.begin() + signature.size);
		}

		cur = end;
		mem = {};
	}

	return results;
}

#pragma clang diagnostic pop
