# SPDX-FileCopyrightText: 2026 Neptuwunium
#
# SPDX-License-Identifier: EUPL-1.2

project('ktgl_hook', 'cpp',
	license: 'EUPL-1.2',
	version: '1.0.0',
	default_options: [
		'prefix=/usr',
		'cpp_std=c++20'
	],
    meson_version: '>=1.2.1')

compiler = meson.get_compiler('cpp')

cpp_args = []

cpp_args = compiler.get_supported_arguments(
    '/wd4061',
    '/wd4068',
    '/wd4070',
    '/wd4201',
    '/wd4365',
    '/wd4464',
    '/wd4582',
    '/wd4583',
    '/wd4623',
    '/wd4625',
    '/wd4626',
    '/wd4668',
    '/wd4710',
    '/wd4711',
    '/wd4820',
    '/wd4866',
    '/wd5027',
    '/wd5039',
    '/wd5045',
    '/wd5267',
    '/utf-8',
    '/EHsc',
    '-fPIC',
    '-finput-charset=utf-8',
    '-fexec-charset=utf-8',
    '-faddrsig',
    '-faligned-new',
    '-Wno-unknown-pragmas',
    '-Wall',
    '-Wextra',
    '-Wno-pedantic',
    '-Wno-unused-but-set-variable',
    '-Wno-unused-variable',
    '-Wno-unused-parameter',
    '-Wno-deprecated-literal-operator',
)

minhook_dep = dependency('minhook', version: '>= 1.3.3')

nlohmann_json_dep = dependency('', required: false)
if not compiler.check_header('nlohmann/json.hpp')
    nlohmann_json_dep = dependency('nlohmann_json', version: '>= 3.11.2')
endif

shlwapi_dep = compiler.find_library('shlwapi', required: true)

subproject('hid_hook', default_options: {
    'hook_name': meson.project_name()
})

shared_library(meson.project_name(), [
        'src/main.cpp',
        'src/runtime.cpp',
        'src/signature_engine.cpp',
    ],
    link_args: compiler.get_supported_arguments('-static-libgcc', '-static-libstdc++'),
    dependencies: [
        minhook_dep,
        nlohmann_json_dep,
        shlwapi_dep,
    ],
    name_prefix: '',
    cpp_args: cpp_args
)
