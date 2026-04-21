// SPDX-FileCopyrightText: 2026 Neptuwunium
//
// SPDX-License-Identifier: EUPL-1.2

#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <vector>

#include "signature_types.hpp"

namespace ktgl_hook {
	auto
	scan(HMODULE module, const hex_signature &signature) -> std::vector<intptr_t>;
} // namespace ktgl_hook
