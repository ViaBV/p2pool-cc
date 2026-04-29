cmake_minimum_required(VERSION 3.14)
project(p2pool-cc VERSION 0.1.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
# required for nlohmann/json with CMake 3.29+
set(CMAKE_POLICY_VERSION_MINIMUM 3.5 CACHE STRING "" FORCE)

include(FetchContent)
FetchContent_Declare(json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.2
  GIT_SHALLOW TRUE
)
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(json)

find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

# Stratum Asio migration (Linux): standalone Asio (header-only) + Threads.
# Boost.Asio is not required; equivalent API for later StratumAsioServer.
option(P2POOL_USE_STANDALONE_ASIO "Fetch standalone Asio for Stratum/tests" ON)

if(P2POOL_USE_STANDALONE_ASIO)
    FetchContent_Declare(asio_standalone
        GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
        GIT_TAG asio-1-30-2
        GIT_SHALLOW TRUE
    )
    FetchContent_GetProperties(asio_standalone)
    if(NOT asio_standalone_POPULATED)
        FetchContent_Populate(asio_standalone)
    endif()
    add_library(p2pool_standalone_asio INTERFACE)
    target_include_directories(p2pool_standalone_asio INTERFACE
        ${asio_standalone_SOURCE_DIR}/asio/include
    )
    target_compile_definitions(p2pool_standalone_asio INTERFACE ASIO_STANDALONE)
    target_link_libraries(p2pool_standalone_asio INTERFACE Threads::Threads)
endif()

add_library(p2pool_core INTERFACE)
target_include_directories(p2pool_core INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/litecoin_scrypt
    ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash
    ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash/sha3
    ${OPENSSL_INCLUDE_DIR}
    ${json_SOURCE_DIR}/single_include
)
target_link_libraries(p2pool_core INTERFACE
    OpenSSL::SSL
    OpenSSL::Crypto
    CURL::libcurl
    Threads::Threads
)

set(P2POOL_CC_STRATUM_ASIO_SRC "")
if(NOT WIN32 AND P2POOL_USE_STANDALONE_ASIO)
    list(APPEND P2POOL_CC_STRATUM_ASIO_SRC src/stratum_asio.cpp)
endif()

add_executable(p2pool-cc
    src/compat_diag.cpp
    src/main.cpp
    src/metrics_history.cpp
    src/stratum_user.cpp
    src/network_config.cpp
    src/rpc_client.cpp
    src/stratum_server.cpp
    src/stratum_submit_shared.cpp
    src/work.cpp
    src/share_verify.cpp
    src/crypto.cpp
    src/web_ui.cpp
    src/p2p_server.cpp
    src/p2p_log.cpp
    src/share_tracker.cpp
    src/share_stratum.cpp
    src/p2pool_share.cpp
    src/recent_data.cpp
    src/sha256_midstate.cpp
    litecoin_scrypt/scrypt.c
    external/x11hash/x11.c
    external/x11hash/sha3/blake.c
    external/x11hash/sha3/bmw.c
    external/x11hash/sha3/groestl.c
    external/x11hash/sha3/jh.c
    external/x11hash/sha3/keccak.c
    external/x11hash/sha3/skein.c
    external/x11hash/sha3/luffa.c
    external/x11hash/sha3/cubehash.c
    external/x11hash/sha3/shavite.c
    external/x11hash/sha3/simd.c
    external/x11hash/sha3/echo.c
    external/x11hash/sha3/aes_helper.c
    ${P2POOL_CC_STRATUM_ASIO_SRC}
)

target_link_libraries(p2pool-cc PRIVATE p2pool_core)
if(NOT WIN32 AND P2POOL_USE_STANDALONE_ASIO)
    target_link_libraries(p2pool-cc PRIVATE p2pool_standalone_asio)
    target_compile_definitions(p2pool-cc PRIVATE P2POOL_HAVE_STANDALONE_ASIO=1)
endif()

option(P2POOL_BUILD_TESTS "Build p2pool-cc unit tests (ctest)" ON)
if(P2POOL_BUILD_TESTS)
    enable_testing()
    add_executable(p2pool-test-thread-pool tests/test_thread_pool.cpp)
    target_include_directories(p2pool-test-thread-pool PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_link_libraries(p2pool-test-thread-pool PRIVATE Threads::Threads)
    add_test(NAME thread_pool COMMAND p2pool-test-thread-pool)

    if(P2POOL_USE_STANDALONE_ASIO)
        add_executable(asio_echo_server tests/asio_echo_server.cpp)
        target_link_libraries(asio_echo_server PRIVATE p2pool_standalone_asio)
        add_test(NAME asio_echo_server COMMAND asio_echo_server --self-test)
    endif()

    if(NOT WIN32 AND P2POOL_USE_STANDALONE_ASIO)
        find_program(PYTHON3_EXECUTABLE NAMES python3 python)
        if(PYTHON3_EXECUTABLE)
            add_test(
                NAME stratum_load_smoke
                COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_stratum_load_smoke.sh $<TARGET_FILE:p2pool-cc>
                WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
        endif()
    endif()
endif()

if(NOT WIN32)
    add_executable(p2pool-p2p-probe tools/p2pool_p2p_probe.cpp)
    target_link_libraries(p2pool-p2p-probe PRIVATE OpenSSL::Crypto)

    add_executable(share-wire-key
        tools/share_wire_key.cpp
        src/share_tracker.cpp
        src/crypto.cpp
        src/sha256_midstate.cpp
        src/p2pool_share.cpp
        src/network_config.cpp
        src/p2p_log.cpp
        src/rpc_client.cpp
        src/work.cpp
        src/share_verify.cpp
        src/stratum_user.cpp
        litecoin_scrypt/scrypt.c
        external/x11hash/x11.c
        external/x11hash/sha3/blake.c
        external/x11hash/sha3/bmw.c
        external/x11hash/sha3/groestl.c
        external/x11hash/sha3/jh.c
        external/x11hash/sha3/keccak.c
        external/x11hash/sha3/skein.c
        external/x11hash/sha3/luffa.c
        external/x11hash/sha3/cubehash.c
        external/x11hash/sha3/shavite.c
        external/x11hash/sha3/simd.c
        external/x11hash/sha3/echo.c
        external/x11hash/sha3/aes_helper.c
    )
    target_include_directories(share-wire-key PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/litecoin_scrypt
        ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash
        ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash/sha3
        ${OPENSSL_INCLUDE_DIR}
        ${json_SOURCE_DIR}/single_include
    )
    target_link_libraries(share-wire-key PRIVATE
        OpenSSL::SSL
        OpenSSL::Crypto
        CURL::libcurl
        Threads::Threads
    )

    add_executable(snapshot-list-keys
        tools/snapshot_list_keys.cpp
        src/share_tracker.cpp
        src/crypto.cpp
        src/sha256_midstate.cpp
        src/p2pool_share.cpp
        src/network_config.cpp
        src/p2p_log.cpp
        src/rpc_client.cpp
        src/work.cpp
        src/share_verify.cpp
        src/stratum_user.cpp
        litecoin_scrypt/scrypt.c
        external/x11hash/x11.c
        external/x11hash/sha3/blake.c
        external/x11hash/sha3/bmw.c
        external/x11hash/sha3/groestl.c
        external/x11hash/sha3/jh.c
        external/x11hash/sha3/keccak.c
        external/x11hash/sha3/skein.c
        external/x11hash/sha3/luffa.c
        external/x11hash/sha3/cubehash.c
        external/x11hash/sha3/shavite.c
        external/x11hash/sha3/simd.c
        external/x11hash/sha3/echo.c
        external/x11hash/sha3/aes_helper.c
    )
    target_include_directories(snapshot-list-keys PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/litecoin_scrypt
        ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash
        ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash/sha3
        ${OPENSSL_INCLUDE_DIR}
        ${json_SOURCE_DIR}/single_include
    )
    target_link_libraries(snapshot-list-keys PRIVATE
        OpenSSL::SSL
        OpenSSL::Crypto
        CURL::libcurl
        Threads::Threads
    )

    add_executable(analyze-sharechain-health
        tools/analyze_sharechain_health.cpp
        src/share_tracker.cpp
        src/crypto.cpp
        src/sha256_midstate.cpp
        src/p2pool_share.cpp
        src/network_config.cpp
        src/p2p_log.cpp
        src/rpc_client.cpp
        src/work.cpp
        src/share_verify.cpp
        src/stratum_user.cpp
        litecoin_scrypt/scrypt.c
        external/x11hash/x11.c
        external/x11hash/sha3/blake.c
        external/x11hash/sha3/bmw.c
        external/x11hash/sha3/groestl.c
        external/x11hash/sha3/jh.c
        external/x11hash/sha3/keccak.c
        external/x11hash/sha3/skein.c
        external/x11hash/sha3/luffa.c
        external/x11hash/sha3/cubehash.c
        external/x11hash/sha3/shavite.c
        external/x11hash/sha3/simd.c
        external/x11hash/sha3/echo.c
        external/x11hash/sha3/aes_helper.c
    )
    target_include_directories(analyze-sharechain-health PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/litecoin_scrypt
        ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash
        ${CMAKE_CURRENT_SOURCE_DIR}/external/x11hash/sha3
        ${OPENSSL_INCLUDE_DIR}
        ${json_SOURCE_DIR}/single_include
    )
    target_link_libraries(analyze-sharechain-health PRIVATE
        OpenSSL::SSL
        OpenSSL::Crypto
        CURL::libcurl
        Threads::Threads
    )
endif()
if(WIN32)
    target_link_libraries(p2pool-cc PRIVATE ws2_32)
endif()

target_compile_definitions(p2pool-cc PRIVATE
    $<$<NOT:$<BOOL:${BUILD_SHARED_LIBS}>>:JSON_USE_IMPLICIT_CONVERSIONS=0>
)
