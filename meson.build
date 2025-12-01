project(
  'dpa',
  ['c', 'cpp'],
  version: '1.0.0',
  meson_version: '>=0.63.0'
)
cc = meson.get_compiler('c')


inc = include_directories('include')

readline_dep = cc.find_library('readline', required: true)
ncurses_dep = cc.find_library('ncurses', required: true)


lib_dir_abs = meson.project_build_root()

# Bibliothèque partagée (sera dans build/libdpa.so)
dpa_lib = shared_library(
  'dpa',
  'src/dpa.c',
  include_directories: inc,
  install: false
)

# Exécutable main
main_exe = executable(
  'main',
  'src/main.c',
  link_with: dpa_lib,
  include_directories: inc,
  dependencies: [readline_dep, ncurses_dep],
  install: true,
  install_dir: join_paths(meson.project_source_root(), 'tools'),

  build_rpath: lib_dir_abs,
  install_rpath: lib_dir_abs
)



helloworld_exe = executable(
  'helloworld',
  'test/targets/helloworld.c',
  include_directories: inc,
  install: true,
  install_dir: join_paths(meson.project_source_root(), 'bin')
)

counter_exe = executable(
  'counter',
  'test/targets/counter.c',
  include_directories: inc,
  install: true,
  install_dir: join_paths(meson.project_source_root(), 'bin')
)

# Tests Catch2
catch2_dep = dependency('catch2', required: false)
catch2_main_dep = dependency('catch2-with-main', required: false)

test_exe = executable(
  'test_launch',
  'test/test_launch.cpp',
  link_with: dpa_lib,
  include_directories: inc,
  dependencies: [catch2_dep, catch2_main_dep],
  install: true,
  install_dir: join_paths(meson.project_source_root(), 'bin'),

  build_rpath: lib_dir_abs,
  install_rpath: lib_dir_abs
)

test('launch tests', test_exe)

test_registers_exe = executable(
  'test_registers',
  'test/test_registers.cpp',
  link_with: dpa_lib,
  include_directories: inc,
  dependencies: [catch2_dep, catch2_main_dep],
  install: true,
  install_dir: join_paths(meson.project_source_root(), 'bin'),

  build_rpath: lib_dir_abs,
  install_rpath: lib_dir_abs
)

test('register tests', test_registers_exe)

test_memory_exe = executable(
  'test_memory',
  'test/test_memory.cpp',
  link_with: dpa_lib,
  include_directories: inc,
  dependencies: [catch2_dep, catch2_main_dep],
  install: true,
  install_dir: join_paths(meson.project_source_root(), 'bin'),

  build_rpath: lib_dir_abs,
  install_rpath: lib_dir_abs
)

test('memory tests', test_memory_exe)

run_target('caps',
  command : [
    'sh', '-c',
    # Note : On doit appliquer les droits sur le fichier DANS tools/
    'sudo setcap cap_sys_ptrace+ep ' + join_paths(meson.project_source_root(), 'tools/main') + ' && ' +
    'echo "Droits appliqués sur tools/main !"'
  ],
  depends : main_exe
)
