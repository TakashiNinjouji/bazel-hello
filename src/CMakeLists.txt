cmake_minimum_required(VERSION 4.5)
project(hello VERSION 0.0.1 LANGUAGES C
    DESCRIPTION "Hello World Sample"
    SPDX_LICENSE MIT-0)
add_library(hello STATIC hello.c)
add_executable(myHello main.c)
target_link_libraries(myHello PRIVATE hello)
set_target_properties(hello myHello PROPERTIES SPDX_LICENSE MIT-0)
install(TARGETS hello myHello EXPORT helloTargets)
install(SBOM hello EXPORTS helloTargets DATA_LICENSE CC0-1.0)

