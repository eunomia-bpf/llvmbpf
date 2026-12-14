# Builds example/basic.cpp against an installed llvmbpf:
#   cmake -S example/find-package -B build-consumer -DCMAKE_PREFIX_PATH=<prefix>
cmake_minimum_required(VERSION 3.16)
# LLVMConfig.cmake runs C compile checks, so C is enabled too.
project(llvmbpf_find_package_example LANGUAGES C CXX)

find_package(llvmbpf CONFIG REQUIRED)

add_executable(basic ../basic.cpp)
set_property(TARGET basic PROPERTY CXX_STANDARD 20)
target_link_libraries(basic PRIVATE llvmbpf::llvmbpf_vm)
