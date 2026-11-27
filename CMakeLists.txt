cmake_minimum_required(VERSION 3.16)
project(parallel_fprint LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)

find_path(PAM_INCLUDE_DIR NAMES security/pam_modules.h security/pam_ext.h REQUIRED)
find_library(PAM_LIBRARY NAMES pam REQUIRED)

add_library(parallel_fprint MODULE
    src/main.cpp
)

set_target_properties(parallel_fprint PROPERTIES
    PREFIX ""
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(parallel_fprint PRIVATE
    ${PAM_INCLUDE_DIR}
)

target_link_libraries(parallel_fprint PRIVATE
    ${PAM_LIBRARY}
    PkgConfig::SYSTEMD
    Threads::Threads
)

install(TARGETS parallel_fprint
    LIBRARY DESTINATION "/usr/lib/security"
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
                GROUP_READ GROUP_EXECUTE
                WORLD_READ WORLD_EXECUTE
)
