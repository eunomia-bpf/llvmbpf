cmake_minimum_required(VERSION 3.16)
cmake_policy(SET CMP0079 NEW)
project(
    "llvm-bpf-jit"
    LANGUAGES C CXX
    VERSION 0.1.0
)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Debug")
endif()

if(NOT DEFINED SPDLOG_ACTIVE_LEVEL)
    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        add_compile_definitions(SPDLOG_ACTIVE_LEVEL=SPDLOG_LEVEL_TRACE)
    else()
        add_compile_definitions(SPDLOG_ACTIVE_LEVEL=SPDLOG_LEVEL_INFO)
    endif()
endif()

include(GNUInstallDirs)
set(LLVMBPF_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")

function(bpftime_setup_target target)
    set_property(TARGET ${target} PROPERTY CXX_STANDARD 20)
    target_include_directories(${target}
        PUBLIC
            $<BUILD_INTERFACE:${LLVMBPF_SOURCE_DIR}/src>
            $<BUILD_INTERFACE:${LLVMBPF_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/llvmbpf>)
    set_target_properties(${target} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
endfunction()

function(bpftime_add_executable target)
    add_executable(${target} ${ARGN})
    bpftime_setup_target(${target})
endfunction()

function(bpftime_add_library target)
    add_library(${target} ${ARGN})
    bpftime_setup_target(${target})
endfunction()

bpftime_add_library(llvmbpf_vm
    src/llvm_jit_context.cpp
    src/compiler.cpp
    src/compiler_utils.cpp
    src/vm.cpp
)

set_target_properties(llvmbpf_vm PROPERTIES ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/../")

find_package(LLVM REQUIRED CONFIG)

# LLVM packages supply either a CMake list or a space-separated flags string.
string(REPLACE ";" " " LLVMBPF_LLVM_DEFINITIONS "${LLVM_DEFINITIONS}")
separate_arguments(LLVMBPF_LLVM_DEFINITIONS NATIVE_COMMAND "${LLVMBPF_LLVM_DEFINITIONS}")
target_compile_definitions(llvmbpf_vm PUBLIC ${LLVMBPF_LLVM_DEFINITIONS})
message(STATUS "Checking LLVM_VERSION_MAJOR macro value...")
message(STATUS "LLVM_VERSION_MAJOR is: ${LLVM_VERSION_MAJOR}")
message(STATUS "LLVM_DEFINITIONS = ${LLVM_DEFINITIONS}")
if(${LLVM_PACKAGE_VERSION} VERSION_LESS 15)
    message(FATAL_ERROR "LLVM version must be >=15")
endif()

option(ENABLE_LLVM_SHARED "Link shared library of LLVM" NO)
option(BUILD_LLVM_AOT_CLI "Build AOT cli, which rely on libbpf" NO)
option(BPFTIME_ENABLE_LLVM_PRELOAD "Enable openEuler-specific LLVM preload workaround" OFF)

# ROCm's LLVM package may contain only AMDGPU, SPIRV and the native target.
# CPU JIT and ROCm support do not require the NVPTX backend.
if("NVPTX" IN_LIST LLVM_TARGETS_TO_BUILD)
    target_compile_definitions(llvmbpf_vm PRIVATE LLVMBPF_HAS_NVPTX=1)
elseif(LLVMBPF_ENABLE_PTX OR BPFTIME_ENABLE_CUDA_ATTACH)
    message(FATAL_ERROR "CUDA/PTX support requires an LLVM installation with the NVPTX backend")
endif()

if(ENABLE_LLVM_SHARED)
    list(PREPEND LLVM_LIBS LLVM)
else()
    set(LLVM_COMPONENTS
        Core
        Support
        Target
        Analysis
        ipo
        TransformUtils
        BitReader
        AsmParser
        Linker
        MC
        MCParser
        MCDisassembler
        Object
        ExecutionEngine
        RuntimeDyld
        OrcJIT
        MCJIT
        # Host backend only (X86 / AArch64 / RISCV / ...), provided by
        # LLVMConfig.cmake. Do NOT use LLVM_TARGETS_TO_BUILD here: distro
        # packages set it to every backend, which bloats the agent by ~60MB.
        ${LLVM_NATIVE_ARCH}
    )

    if("NVPTX" IN_LIST LLVM_TARGETS_TO_BUILD)
        list(APPEND LLVM_COMPONENTS NVPTX)
    endif()

    # Add SPIR-V components only if SPIR-V is enabled and LLVM version supports it
    if(LLVMBPF_ENABLE_SPIRV AND ${LLVM_VERSION_MAJOR} GREATER_EQUAL 18)
        list(APPEND LLVM_COMPONENTS
            SPIRVCodeGen
            SPIRVDesc
            SPIRVInfo
        )
        message(STATUS "Adding SPIR-V LLVM components (LLVM ${LLVM_VERSION_MAJOR})")
    endif()

    llvm_map_components_to_libnames(LLVM_LIBS ${LLVM_COMPONENTS})
endif()
# Install the static library, its public headers and a CMake package when
# llvmbpf is built on its own (not as a subproject such as bpftime).
# See "Install the library" in README.md.
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(LLVMBPF_INSTALL_DEFAULT ON)
else()
    set(LLVMBPF_INSTALL_DEFAULT OFF)
endif()
option(LLVMBPF_INSTALL "Generate install rules for llvmbpf_vm" ${LLVMBPF_INSTALL_DEFAULT})

include(FetchContent)

if(NOT DEFINED SPDLOG_INCLUDE)
    message(STATUS " Adding spdlog seperately..")

    # spdlog
    # Fetch spdlog
    FetchContent_Declare(
        spdlog
        GIT_REPOSITORY https://github.com/gabime/spdlog.git
        GIT_TAG v1.15.2 # Specify the version you want to use
    )

    # The installed static llvmbpf_vm references this spdlog build, so it is
    # installed next to it.
    if(LLVMBPF_INSTALL)
        set(SPDLOG_INSTALL ON)
    endif()

    # Make the spdlog target available
    FetchContent_MakeAvailable(spdlog)
endif()

# if BPFTIME_LLVM_JIT is set, then it's built in the bpftime project.
# If not, it's built as a standalone library.
if(${BPFTIME_LLVM_JIT})
    add_subdirectory(cli)
else()
    if(${BUILD_LLVM_AOT_CLI})
        add_subdirectory(cli)
    endif()


    if(${BPFTIME_ENABLE_UNIT_TESTING})
        if(NOT TARGET Catch2)
            message(STATUS "Adding Catch2 by FetchContent at llvmbpf")
            FetchContent_Declare(
                Catch2
                GIT_REPOSITORY https://github.com/catchorg/Catch2.git
                GIT_TAG v3.4.0 # Specify the version you want to use
            )

            # Make the Catch2 target available
            FetchContent_MakeAvailable(Catch2)
        endif()
    endif()
endif()

message(STATUS "LLVM_LIBS=${LLVM_LIBS}")

# Match LLVM's RTTI setting to avoid unresolved typeinfo symbols when
# linking against static LLVM builds compiled with -fno-rtti.
if(DEFINED LLVM_ENABLE_RTTI AND NOT LLVM_ENABLE_RTTI)
    message(STATUS "LLVM was built without RTTI; compiling llvmbpf_vm with -fno-rtti")
    target_compile_options(llvmbpf_vm PRIVATE -fno-rtti)
endif()

target_link_libraries(llvmbpf_vm PRIVATE ${LLVM_LIBS} PRIVATE spdlog::spdlog)
target_include_directories(llvmbpf_vm
    PRIVATE ${LLVM_INCLUDE_DIRS} ${SPDLOG_INCLUDE} ${Boost_INCLUDE} ../include include # LLVM jit also used these headers
)
add_dependencies(llvmbpf_vm spdlog::spdlog)
if(BPFTIME_ENABLE_LLVM_PRELOAD)
    target_compile_definitions(llvmbpf_vm PRIVATE BPFTIME_ENABLE_LLVM_PRELOAD=1)
endif()

if(LLVMBPF_INSTALL)
    include(CMakePackageConfigHelpers)
    install(TARGETS llvmbpf_vm EXPORT llvmbpfTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
    # llvmbpf.hpp includes <ebpf_inst.h>, so both go into one directory.
    install(FILES include/llvmbpf.hpp src/ebpf_inst.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/llvmbpf)

    set(LLVMBPF_CMAKE_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/llvmbpf)
    install(EXPORT llvmbpfTargets
        NAMESPACE llvmbpf::
        DESTINATION ${LLVMBPF_CMAKE_DIR})
    configure_package_config_file(cmake/llvmbpfConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/llvmbpfConfig.cmake
        INSTALL_DESTINATION ${LLVMBPF_CMAKE_DIR})
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/llvmbpfConfigVersion.cmake
        COMPATIBILITY SameMinorVersion)
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/llvmbpfConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/llvmbpfConfigVersion.cmake
        DESTINATION ${LLVMBPF_CMAKE_DIR})
endif()

# SPIR-V support requires LLVM 18+ (native backend in LLVM 20+)
if(LLVMBPF_ENABLE_SPIRV)
    if(${LLVM_VERSION_MAJOR} LESS 18)
        message(FATAL_ERROR "SPIR-V support requires LLVM 18 or higher. Current version: ${LLVM_VERSION_MAJOR}.${LLVM_VERSION_MINOR}")
    endif()
    if(${LLVM_VERSION_MAJOR} GREATER_EQUAL 20)
        message(STATUS "SPIR-V: Using native LLVM backend (LLVM ${LLVM_VERSION_MAJOR})")
    elseif(${LLVM_VERSION_MAJOR} GREATER_EQUAL 18)
        message(STATUS "SPIR-V: LLVM ${LLVM_VERSION_MAJOR} detected. Native backend available in LLVM 20+")
        message(STATUS "SPIR-V: Consider upgrading to LLVM 20 for native support")
    endif()
    target_compile_definitions(llvmbpf_vm PRIVATE LLVMBPF_HAS_SPIRV=1)
endif()

if(BPFTIME_ENABLE_CODE_COVERAGE)
    target_compile_options(llvmbpf_vm PUBLIC -O0 -g -fprofile-arcs -ftest-coverage)
    target_link_options(llvmbpf_vm PUBLIC -fprofile-arcs -ftest-coverage)
    message(DEBUG "Code coverage is enabled and provided with GCC.")
endif()

if(BPFTIME_ENABLE_UNIT_TESTING)
    message(STATUS "Build unit tests for the project. Tests should always be found in the test folder\n")
    enable_testing()
    add_subdirectory(test)
endif()

add_subdirectory(example)


option(LLVMBPF_ENABLE_PTX "Whether build the ptx demo program, which requires CUDA" OFF)
option(LLVMBPF_ENABLE_SPIRV "Whether build the SPIR-V demo program, which requires OpenCL" OFF)

if(LLVMBPF_ENABLE_PTX)
    add_subdirectory(example/ptx)
endif()

if(LLVMBPF_ENABLE_SPIRV)
    add_subdirectory(example/spirv)
endif()
