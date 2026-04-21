// SPDX-FileCopyrightText: 2026 Neptuwunium
//
// SPDX-License-Identifier: EUPL-1.2

#include <chrono>
#include <cstdio>
#include <fstream>
#include <memory>
#include <ostream>
#include <thread>
#include <filesystem>
#include <unordered_set>
#include <mutex>

#include "runtime.hpp"
#include "signature.hpp"
#include "signature_engine.hpp"

#include <MinHook.h>
#include <nlohmann/json.hpp>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmicrosoft-cast"

namespace {
	HMODULE g_renderdoc = nullptr;
	bool g_minhook_initialized = false;
	bool has_exited = false;
} // namespace

namespace ktgl_hook {
	std::ofstream g_output;
	std::ofstream g_rtti;
	HMODULE g_game_module = nullptr;

#pragma clang diagnostic push
#pragma ide diagnostic ignored "cppcoreguidelines-pro-bounds-pointer-arithmetic"
	std::mutex ktgl_struct_mutex;

	auto
	find_addresses(const hex_signature &signature) -> std::vector<intptr_t> {
		std::vector<intptr_t> pointers = scan(g_game_module, signature);

		if (pointers.empty()) {
			g_output << "[ktgl] could not find " << signature.name << " pointer, aborting\n";
			return {};
		}

		g_output << "[ktgl] found " << pointers.size() << " " << signature.name << " pointers" << std::dec << "\n";

		return pointers;
	}

	auto
	find_address(const hex_signature &signature, const size_t limit, const int select) -> intptr_t {
		const auto pointers = find_addresses(signature);

		if (pointers.empty()) {
			return 0;
		}

		if (pointers.size() > limit) {
			g_output << "[ktgl] found " << pointers.size() << " " << signature.name << " pointers, too many. aborting\n";
			return 0;
		}

		const auto pointer = pointers[select];

		g_output << "[ktgl] found " << signature.name << " pointer at " << std::hex << pointer << std::dec << "\n";

		return pointer;
	}

	auto
	load_rel_var(const intptr_t ptr, const int rel_address) -> void * {
		if (ptr == 0) {
			return nullptr;
		}

		const auto rip = reinterpret_cast<uint8_t*>(ptr) + rel_address + REL_ADDRESS_SIZE;
		const auto target = *reinterpret_cast<uint32_t *>(ptr + rel_address);
		return rip + target;
	}

	// ReSharper disable twice CppParameterMayBeConst
	auto
	create_hook(const std::string_view &name, LPVOID pointer, LPVOID detour, LPVOID *original) -> void {
		if (!g_minhook_initialized) {
			if (MH_Initialize() != MH_OK) {
				g_output << "[ktgl] failed to initialize minhook\n";
				return;
			}
			g_minhook_initialized = true;
		}

		if (MH_CreateHook(pointer, detour, original) != MH_OK) {
			g_output << "[ktgl] failed to create " << name << " hook\n";
			return;
		}

		if (MH_EnableHook(pointer) != MH_OK) {
			g_output << "[ktgl] failed to enable " << name << " hook\n";
			return;
		}

		g_output << "[ktgl] created " << name << " hook\n";
	}

	// ReSharper disable once CppParameterMayBeConst
	auto
	create_hook(const hex_signature &signature, LPVOID detour, LPVOID *original, const size_t limit, const int select) -> void {
		const auto pointer = find_address(signature, limit, select);
		if (pointer == 0) {
			return;
		}

		create_hook(signature.name, reinterpret_cast<LPVOID>(pointer), detour, original);
	}

	auto
	null_func() -> void { }

	auto
	return_true() -> bool {
		return true;
	}

	auto
	return_false() -> bool {
		return false;
	}

	struct PropertyInfo {
		uint32_t flags;
		uint32_t hash;
		const char* name;
		const char* description;
	};

	using struct_get_props_t = uint32_t (*)(intptr_t self, PropertyInfo* infos, uint32_t infoCount, uint32_t startIndex);
	using struct_get_name_t = const char** (*)(intptr_t self, const char** dest);
	using struct_get_hash_t = uint32_t (*)(intptr_t self);
	using struct_get_num_base_count_t = uint32_t (*)(intptr_t self);
	using struct_get_get_base_t = uint32_t (*)(intptr_t self, uint32_t index);

	constexpr int32_t STRUCT_VTABLE_GET_PROPS_INDEX = 2;
	constexpr int32_t STRUCT_VTABLE_GET_NAME_INDEX = 3;
	constexpr int32_t STRUCT_VTABLE_GET_HASH_INDEX = 4;
	constexpr int32_t STRUCT_VTABLE_GET_BASE_COUNT_INDEX = 5;
	constexpr int32_t STRUCT_VTABLE_GET_BASE_INDEX = 6;
	constexpr int32_t STRUCT_VTABLE_GET_DESC_INDEX = 7;

	using register_struct_t = bool (*)(intptr_t self, uint32_t hash, intptr_t instance);
	register_struct_t game_register_struct = nullptr;
	std::unordered_set<uint32_t> seen{};

	bool registerStruct(intptr_t self, uint32_t hash, intptr_t instance) {
		if(!game_register_struct(self, hash, instance)) {
			return false;
		}

		if(instance && *reinterpret_cast<intptr_t*>(instance)) {
			g_output << std::hex;
			g_output << "[ktgl] got instance " << reinterpret_cast<intptr_t>(instance) << "\n";
			g_output.flush();

			std::lock_guard guard(ktgl_struct_mutex);
			if(!seen.insert(hash).second) {
				return true;
			}
			intptr_t* vtable = *reinterpret_cast<intptr_t**>(instance);

			auto getName = reinterpret_cast<struct_get_name_t>(vtable[STRUCT_VTABLE_GET_NAME_INDEX]);
			auto getDesc = reinterpret_cast<struct_get_name_t>(vtable[STRUCT_VTABLE_GET_DESC_INDEX]);
			auto getHash = reinterpret_cast<struct_get_hash_t>(vtable[STRUCT_VTABLE_GET_HASH_INDEX]);
			auto getProps = reinterpret_cast<struct_get_props_t>(vtable[STRUCT_VTABLE_GET_PROPS_INDEX]);
			auto getBaseCount = reinterpret_cast<struct_get_num_base_count_t>(vtable[STRUCT_VTABLE_GET_BASE_COUNT_INDEX]);
			auto getBase = reinterpret_cast<struct_get_get_base_t>(vtable[STRUCT_VTABLE_GET_BASE_INDEX]);

			nlohmann::json entry;
			const char* name = nullptr;
			const char* description = nullptr;
			getName(instance, &name);
			getDesc(instance, &description);

			entry["vtable"] = *reinterpret_cast<intptr_t*>(instance);
			entry["name"] = name && *name ? name : "";
			entry["description"] = description && *description ? description : "";
			entry["hash"] = hash;
			if(getHash(instance) != hash) {
				entry["classHash"] = getHash(instance);
			}

			constexpr uint32_t PROP_COUNT = 0x7f;
			PropertyInfo propInfos[PROP_COUNT] = {};
			uint32_t propIndex = 0;

			uint64_t readProps = 0;
			nlohmann::json::array_t props;
			do {
				readProps = getProps(instance, reinterpret_cast<PropertyInfo*>(&propInfos), PROP_COUNT, propIndex);
				for (auto i = 0u; i < readProps; ++i, ++propIndex) {
					nlohmann::json prop;
					prop["count"] = propInfos[i].flags & 0xFFFFFF;
					prop["type"] = propInfos[i].flags >> 24;
					prop["name"] = propInfos[i].name && *propInfos[i].name ? propInfos[i].name : "";
					prop["description"] = propInfos[i].description && *propInfos[i].description ? propInfos[i].description : "";
					prop["hash"] = propInfos[i].hash;
					props.push_back(prop);
				}
			} while(readProps > 0);
			entry["properties"] = props;

			auto count = getBaseCount(instance);

			nlohmann::json::array_t bases;
			for (auto i = 0u; i < count; ++i) {
				bases.push_back(getBase(instance, i));
			}
			entry["namespace"] = bases;

			g_rtti << entry.dump() << "\n";
			g_rtti.flush();
		}

		return true;
	}
	
#pragma clang diagnostic pop

	namespace runtime {
		auto
		init() -> void {
			// this runs on the main thread

			g_output.open("./ktgl_hook.log");
			g_rtti.open("./rtti.jsonl");
			g_output << "[ktgl] init\n";
			g_output << "[ktgl] version " << KTGL_VERSION << "\n";

			if (atexit(fini)) {
				g_output << "[ktgl] atexit cannot be registered\n";
			}
			if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN, nullptr, &g_game_module)) {
				g_output << "[ktgl] unable to get the executable handle.\n";
				return;
			}

			g_output.flush();
			create_hook(OBJDB_STRUCT_REG_SIGNATURE, reinterpret_cast<LPVOID>(&registerStruct), reinterpret_cast<LPVOID *>(&game_register_struct));
		}

		auto
		fini() -> void {
			if (has_exited) {
				return;
			}

			has_exited = true;
		}
	} // namespace runtime
} // namespace ktgl_hook

#pragma clang diagnostic pop
