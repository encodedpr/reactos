if (EXISTS ${WebKit_SOURCE_DIR}/../Internal/Tools/WKTestBrowser/CMakeLists.txt)
    add_subdirectory(${WebKit_SOURCE_DIR}/../Internal/Tools/WKTestBrowser ${CMAKE_CURRENT_BINARY_DIR}/WKTestBrowser)
endif ()

