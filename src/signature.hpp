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
	MAKE_SIGNATURE(OBJDB_STRUCT_REG_OLD, "48 89 5C 24 ?? 55 57 41 56 48 83 EC 20 33 DB");
} // namespace ktgl_hook
