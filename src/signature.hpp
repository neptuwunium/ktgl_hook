// SPDX-FileCopyrightText: 2026 Neptuwunium
//
// SPDX-License-Identifier: EUPL-1.2

#pragma once

#include <cstdint>

#include "signature_types.hpp"

namespace ktgl_hook {
	constexpr uint32_t REL_ADDRESS_SIZE = 0x4;

	// kidsobjdb struct reg
	MAKE_SIGNATURE(OBJDB_STRUCT_REG, "40 55 56 57 41 56 48 83 EC 28")
	MAKE_SIGNATURE(OBJDB_STRUCT_REG2, "40 56 57 41 56 41 57 48 83 EC 28")
	MAKE_SIGNATURE(OBJDB_STRUCT_REG3, "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 48 89 7C 24 ?? 41 54 41 56 41 57 48 83 EC 20 33 DB 4D 8B F0");
	MAKE_SIGNATURE(OBJDB_STRUCT_REG_OLD, "48 89 5C 24 ?? 55 57 41 56 48 83 EC 20 33 DB");
} // namespace ktgl_hook
