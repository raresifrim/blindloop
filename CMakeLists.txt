# Copyright (c) 2026 Rares Ifrim, National University of Science and Technology POLITEHNICA Bucharest.
# All rights reserved.
#
# CMakeLists.txt — blindloop, the IPCEI protocol benchmark suite (built by build.sh).
#
# Targets:
#   ipcei_zk          the end zones' ADSC-SNARKs + BN254 Schnorr, on the vendored
#                     third_party/adsc-snark (curve BN254)
#   ipcei_sig         Ed25519 uplink / downlink signatures (OpenSSL)
#   ipcei_net         emulated Ethernet: lwIP (vendored third_party/lwip) for the end
#                     zones, the OS's TCP stack for the central node
#   blindloop_mem     per-node heap accounting for run.sh --mem (benches/common/mem, Linux)
#   zk_selftest       checks every zone's proof and both signatures; times them
#   bfv_seal, bfv_openfhe, ckks_seal, ckks_openfhe, tfhe_openfhe[_n32]
#                     the protocol benches (window-lift scenario)
#   ntt_seal, ntt_openfhe, tfhe_lut_openfhe     microbenches
#
# Library locations come from build.sh (-DOPENFHE_ROOT, -DSEAL_ROOT, ...); every
# bench build of one backend (stock, Intel HEXL, rvv-hexl) is its own build dir.
cmake_minimum_required(VERSION 3.16)
project(blindloop C CXX)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/benches/common/Platform.cmake)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# ---------------------------------------------------------------- per-node memory accounting
# benches/common/mem/preload.c: loaded with LD_PRELOAD by run.sh --mem only (Linux, glibc).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_library(blindloop_mem SHARED benches/common/mem/preload.c)
  set_target_properties(blindloop_mem PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
  target_compile_options(blindloop_mem PRIVATE -O2 -fno-builtin-malloc -fno-builtin-calloc -fno-builtin-free)
endif()

# ---------------------------------------------------------------- ZK (vendored ADSC-SNARK)
# The same options on every platform, so the ZK timings stay comparable: BN254,
# portable field arithmetic (no assembly), single thread, -O2 without an ISA flag.
set(ADSC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/adsc-snark)
set(CURVE BN254 CACHE STRING "" FORCE)
set(OPT_FLAGS "-O2" CACHE STRING "" FORCE)
set(USE_ASM OFF CACHE BOOL "" FORCE)
set(MULTICORE OFF CACHE BOOL "" FORCE)
set(WITH_PROCPS OFF CACHE BOOL "" FORCE)
set(WITH_SUPERCOP OFF CACHE BOOL "" FORCE)
set(ETHSNARKS_DISABLE_TESTS ON CACHE BOOL "" FORCE)
# gmp and OpenSSL headers for the fork's libraries: Homebrew's on macOS (on Linux they are
# in the default search path, and -I/usr/include would break GCC's #include_next)
if(APPLE)
  include_directories(${OPENSSL_INCLUDE_DIR} ${DEP_INCLUDE})
endif()
add_subdirectory(${ADSC_DIR} ${CMAKE_BINARY_DIR}/adsc-snark EXCLUDE_FROM_ALL)

# The fork configures its sources through directory properties (add_definitions,
# include_directories): give our ZK library exactly the same ones.
get_directory_property(ADSC_DEFS DIRECTORY ${ADSC_DIR} COMPILE_DEFINITIONS)
get_directory_property(ADSC_INCS DIRECTORY ${ADSC_DIR} INCLUDE_DIRECTORIES)

add_library(ipcei_zk STATIC benches/common/ipcei/zk.cpp)
set_target_properties(ipcei_zk PROPERTIES CXX_STANDARD 14 CXX_STANDARD_REQUIRED ON)
target_compile_definitions(ipcei_zk PRIVATE ${ADSC_DEFS})
target_compile_options(ipcei_zk PRIVATE -O2 -w)
target_include_directories(ipcei_zk PRIVATE ${ADSC_INCS} ${ADSC_DIR})
target_include_directories(ipcei_zk PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/benches/common)
target_link_libraries(ipcei_zk PUBLIC snark snark_crypto ff OpenSSL::Crypto)

# ---------------------------------------------------------------- harness
add_library(ipcei_sig STATIC benches/common/ipcei/sig.cpp)
set_target_properties(ipcei_sig PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
target_include_directories(ipcei_sig PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/benches/common)
target_link_libraries(ipcei_sig PUBLIC OpenSSL::Crypto)

# The emulated Ethernet (net.hpp): lwIP for the end zones (vendored, third_party/lwip,
# configured by benches/common/ipcei/lwip_port), the OS's TCP stack for the central node.
set(LWIP_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src)
add_library(ipcei_lwip STATIC
  ${LWIP_DIR}/core/def.c ${LWIP_DIR}/core/inet_chksum.c ${LWIP_DIR}/core/init.c ${LWIP_DIR}/core/ip.c
  ${LWIP_DIR}/core/mem.c ${LWIP_DIR}/core/memp.c ${LWIP_DIR}/core/netif.c ${LWIP_DIR}/core/pbuf.c
  ${LWIP_DIR}/core/raw.c ${LWIP_DIR}/core/stats.c ${LWIP_DIR}/core/sys.c ${LWIP_DIR}/core/tcp.c
  ${LWIP_DIR}/core/tcp_in.c ${LWIP_DIR}/core/tcp_out.c ${LWIP_DIR}/core/timeouts.c ${LWIP_DIR}/core/udp.c
  ${LWIP_DIR}/core/ipv4/etharp.c ${LWIP_DIR}/core/ipv4/icmp.c ${LWIP_DIR}/core/ipv4/ip4.c
  ${LWIP_DIR}/core/ipv4/ip4_addr.c ${LWIP_DIR}/core/ipv4/ip4_frag.c ${LWIP_DIR}/netif/ethernet.c)
target_include_directories(ipcei_lwip PUBLIC ${LWIP_DIR}/include
  ${CMAKE_CURRENT_SOURCE_DIR}/benches/common/ipcei/lwip_port)
target_compile_options(ipcei_lwip PRIVATE -O3 ${NATIVE_FLAG} -w)

add_library(ipcei_net STATIC benches/common/ipcei/net.cpp)
set_target_properties(ipcei_net PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
target_compile_options(ipcei_net PRIVATE -O3 ${NATIVE_FLAG})
target_include_directories(ipcei_net PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/benches/common)
target_link_libraries(ipcei_net PUBLIC ipcei_lwip)

add_executable(zk_selftest benches/common/zk_selftest.cpp)
set_target_properties(zk_selftest PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
target_link_libraries(zk_selftest PRIVATE ipcei_zk ipcei_sig)

# ---------------------------------------------------------------- FHE libraries
# One build directory per backend (stock / intel-hexl / rvv-hexl); build.sh passes the
# matching installs. OPENFHE_N32_ROOT is optional (binfhe at NATIVE_SIZE=32).
set(DEPS ${CMAKE_CURRENT_SOURCE_DIR}/deps)
set(IPCEI_BACKEND "stock" CACHE STRING "stock | intel-hexl | rvv-hexl (recorded in every result)")
set(SEAL_ROOT ${DEPS}/stock/seal CACHE PATH "SEAL install prefix (lib/libseal-4.1.a)")
set(SEAL_HEXL_LIB "" CACHE FILEPATH "HEXL library SEAL was built against (empty: none, or SEAL_ROOT/lib/libhexl.a)")
set(OPENFHE_ROOT ${DEPS}/stock/openfhe-n64 CACHE PATH "OpenFHE install prefix, NATIVE_SIZE=64")
set(OPENFHE_N32_ROOT "" CACHE PATH "OpenFHE install prefix, NATIVE_SIZE=32 (optional)")
set(HEXL_ROOT "" CACHE PATH "HEXL install prefix whose headers OpenFHE's HEXL HAL includes, when not installed with OpenFHE (rvv-hexl)")

add_compile_options(-O3 ${NATIVE_FLAG})
find_package(Threads REQUIRED)

# ---- SEAL (an install prefix: build_seal.sh, or rvv-hexl's make seal)
file(GLOB SEAL_LIB "${SEAL_ROOT}/lib/libseal-*.a" "${SEAL_ROOT}/lib64/libseal-*.a")
file(GLOB SEAL_INCLUDES "${SEAL_ROOT}/include/SEAL-*")
if(SEAL_HEXL_LIB STREQUAL "" AND EXISTS "${SEAL_ROOT}/lib/libhexl.a")
  set(SEAL_HEXL_LIB "${SEAL_ROOT}/lib/libhexl.a")   # Intel HEXL fetched by SEAL (build_seal.sh copies it)
endif()
if(SEAL_LIB AND SEAL_INCLUDES)
  file(GLOB seal_config "${SEAL_ROOT}/include/SEAL-*/seal/util/config.h")
  file(STRINGS "${seal_config}" seal_hexl REGEX "^#define SEAL_USE_INTEL_HEXL")
  if(seal_hexl AND SEAL_HEXL_LIB STREQUAL "")
    message(FATAL_ERROR "SEAL under ${SEAL_ROOT} uses HEXL: pass -DSEAL_HEXL_LIB=<libhexl.a>")
  endif()
  if(NOT seal_hexl)
    set(SEAL_HEXL_LIB "")
  endif()
  message(STATUS "SEAL: ${SEAL_LIB} (HEXL: ${SEAL_HEXL_LIB})")
endif()

# ---- OpenFHE (find_openfhe: Platform.cmake)
set(OPENFHE_INC_SUFFIXES openfhe openfhe/core openfhe/pke openfhe/binfhe openfhe/cereal)
function(ipcei_openfhe tgt root)
  find_library(${tgt}_PKE OPENFHEpke PATHS "${root}/lib" "${root}/lib64" NO_DEFAULT_PATH)
  find_library(${tgt}_CORE OPENFHEcore PATHS "${root}/lib" "${root}/lib64" NO_DEFAULT_PATH)
  find_library(${tgt}_BINFHE OPENFHEbinfhe PATHS "${root}/lib" "${root}/lib64" NO_DEFAULT_PATH)
  set(incs "${root}/include")
  foreach(s ${OPENFHE_INC_SUFFIXES})
    list(APPEND incs "${root}/include/${s}")
  endforeach()
  if(NOT HEXL_ROOT STREQUAL "")
    list(APPEND incs "${HEXL_ROOT}/include")
  endif()
  target_include_directories(${tgt} PRIVATE ${incs})
  target_link_libraries(${tgt} PRIVATE ${${tgt}_PKE} ${${tgt}_BINFHE} ${${tgt}_CORE})
  file(GLOB hexl "${root}/lib/libhexl*" "${root}/lib64/libhexl*")   # Intel HEXL installed with OpenFHE
  if(NOT hexl AND NOT HEXL_ROOT STREQUAL "")   # rvv-hexl: its own prefix (shared, as OpenFHE links it)
    file(GLOB hexl "${HEXL_ROOT}/lib/libhexl.so" "${HEXL_ROOT}/lib/libhexl.dylib" "${HEXL_ROOT}/lib/libhexl.a")
  endif()
  if(hexl)
    list(GET hexl 0 hexl)
    target_link_libraries(${tgt} PRIVATE ${hexl})
  endif()
  set_target_properties(${tgt} PROPERTIES BUILD_RPATH "${root}/lib;${root}/lib64")
  if(NOT APPLE)
    # libOPENFHEpke.so needs libOPENFHEbinfhe.so itself. The loader searches an executable's
    # RUNPATH only for its own direct dependencies, and ignores even its DT_RPATH for a
    # library that has a RUNPATH of its own (rvv-hexl's OpenFHE builds do): DT_RPATH, and
    # every OpenFHE library a direct dependency of the bench.
    target_link_options(${tgt} PRIVATE "LINKER:--disable-new-dtags" "LINKER:--no-as-needed")
  endif()
  # the installed package records the version (OpenFHE's version.h needs a define
  # that only exists while OpenFHE itself is built)
  file(GLOB vfile "${root}/lib/OpenFHE/OpenFHEConfigVersion.cmake" "${root}/lib64/OpenFHE/OpenFHEConfigVersion.cmake")
  set(PACKAGE_VERSION "unknown")
  if(vfile)
    list(GET vfile 0 vfile)
    include(${vfile})
  endif()
  target_compile_definitions(${tgt} PRIVATE IPCEI_OPENFHE_VERSION="${PACKAGE_VERSION}")
  omp_setup(${tgt})
endfunction()

function(ipcei_bench tgt src)
  add_executable(${tgt} ${src})
  set_target_properties(${tgt} PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
  target_compile_definitions(${tgt} PRIVATE IPCEI_BACKEND="${IPCEI_BACKEND}")
  target_link_libraries(${tgt} PRIVATE ipcei_zk ipcei_sig ipcei_net Threads::Threads)
endfunction()

# ---------------------------------------------------------------- protocol benches
if(SEAL_LIB AND SEAL_INCLUDES)
  ipcei_bench(bfv_seal benches/bfv/seal_protocol.cpp)
  target_include_directories(bfv_seal PRIVATE ${SEAL_INCLUDES})
  target_link_libraries(bfv_seal PRIVATE ${SEAL_LIB} ${SEAL_HEXL_LIB})
  ipcei_bench(ckks_seal benches/ckks/seal_protocol.cpp)
  target_include_directories(ckks_seal PRIVATE ${SEAL_INCLUDES})
  target_link_libraries(ckks_seal PRIVATE ${SEAL_LIB} ${SEAL_HEXL_LIB})
  # GCC 15 and 16 on x86-64 miscompile SEAL's complex DWT (seal/util/dwthandler.h: a header
  # template, instantiated in this bench by CKKSEncoder::decode) when they vectorise the
  # 4x-unrolled butterflies with FMA contraction on: the decoded slots are wrong (+1 reads
  # 0.75, -1 reads -0.25; 0 of 13 rounds correct). Seen with Ubuntu 26.04's g++ 15.2.0 and
  # g++-16 at -O2 and -O3 with any -march that has FMA; GCC 11, 13 and 14 on x86-64 and
  # GCC 16 on AArch64 are not affected. No contraction in this bench from GCC 15 on, x86-64
  # only; it touches the CKKS encode and decode FFTs alone.
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 15
     AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    target_compile_options(ckks_seal PRIVATE -ffp-contract=off)
    message(STATUS "ckks_seal: -ffp-contract=off (GCC ${CMAKE_CXX_COMPILER_VERSION} x86-64, SEAL DWT miscompile)")
  endif()
  add_executable(ntt_seal benches/ntt/seal_ntt.cpp)
  set_target_properties(ntt_seal PROPERTIES CXX_STANDARD 17)
  target_include_directories(ntt_seal PRIVATE ${SEAL_INCLUDES})
  target_link_libraries(ntt_seal PRIVATE ${SEAL_LIB} ${SEAL_HEXL_LIB} Threads::Threads)
else()
  message(WARNING "SEAL not found under ${SEAL_ROOT}: bfv_seal, ckks_seal and ntt_seal not built")
endif()

if(EXISTS "${OPENFHE_ROOT}/include/openfhe")
  ipcei_bench(bfv_openfhe benches/bfv/openfhe_protocol.cpp)
  ipcei_openfhe(bfv_openfhe ${OPENFHE_ROOT})
  ipcei_bench(ckks_openfhe benches/ckks/openfhe_protocol.cpp)
  ipcei_openfhe(ckks_openfhe ${OPENFHE_ROOT})
  ipcei_bench(tfhe_openfhe benches/tfhe/openfhe_protocol.cpp)
  ipcei_openfhe(tfhe_openfhe ${OPENFHE_ROOT})
  add_executable(tfhe_lut_openfhe benches/tfhe/openfhe_lut_compare.cpp)
  set_target_properties(tfhe_lut_openfhe PROPERTIES CXX_STANDARD 17)
  ipcei_openfhe(tfhe_lut_openfhe ${OPENFHE_ROOT})
  add_executable(ntt_openfhe benches/ntt/openfhe_ntt.cpp)
  set_target_properties(ntt_openfhe PROPERTIES CXX_STANDARD 17)
  ipcei_openfhe(ntt_openfhe ${OPENFHE_ROOT})
else()
  message(WARNING "OpenFHE not found under ${OPENFHE_ROOT}: OpenFHE benches not built")
endif()

if(NOT OPENFHE_N32_ROOT STREQUAL "" AND EXISTS "${OPENFHE_N32_ROOT}/include/openfhe")
  ipcei_bench(tfhe_openfhe_n32 benches/tfhe/openfhe_protocol.cpp)
  ipcei_openfhe(tfhe_openfhe_n32 ${OPENFHE_N32_ROOT})
endif()
